import contextlib
import itertools
import json
import os
import shutil
import stat
import shlex
import threading
import time
import unittest
from collections import Counter
from unittest import mock
from urllib.parse import unquote, urlsplit

from ojodedios import externas
from ojodedios.consola import Consola
from ojodedios.fases import contenido, cves, dns, nuclei, pasivo, puertos, rastreo, vulns, web
from ojodedios.fuentes import ErrorFuente
from ojodedios.modelo import Hallazgo
from ojodedios.pasarela import Pasarela
from ojodedios.motor import Omitida
from ojodedios.ritmo import Cancelado
from tests.laboratorio import ServidorHTTP
from tests.objetivo import TEXTO, Objetivo, contexto, dev, pagina
from tests.test_recon import falsas_fuentes


class Deteccion(unittest.TestCase):
    """Recorrido completo: cada fallo plantado debe aparecer y los sitios sanos, no."""

    @classmethod
    def setUpClass(cls):
        cls.o = o = Objetivo()
        cls.addClassCleanup(o.cerrar)
        # Hosts sueltos en vez del comodín: aquí importa detectar bien, no descubrir nombres.
        hosts = [f"{h}ojo.test:{o.http.puerto}" for h in ("", "tienda.", "dev.", "segura.", "trampa.", "paginas.", "api.", "clon1.")]
        cls.ctx = contexto(cls, o, "\n".join([*hosts, f"127.0.0.1:{o.http.puerto}", "!ojo.test/cuenta/borrar", "!tienda.ojo.test/admin/borrar-todo"]))
        with mock.patch.object(pasivo, "Descargador", falsas_fuentes):
            for fase in (dns, puertos, web, rastreo, contenido, vulns):
                fase.ejecutar(cls.ctx)
        cls.hallazgos = cls.ctx.estado.ordenados()

    addCleanup = classmethod(lambda cls, *a: cls.addClassCleanup(*a))

    def de(self, host, tipo):
        return [h for h in self.hallazgos if h.activo == self.o.url(host) and h.tipo == tipo]

    def exigir(self, host, tipo, severidad, parametro=None, confianza=None):
        encontrados = [h for h in self.de(host, tipo) if parametro in (None, h.parametro)]
        self.assertEqual(len(encontrados), 1, [f"{h.tipo} {h.url} {h.parametro}" for h in self.hallazgos if h.activo == self.o.url(host)])
        self.assertEqual(encontrados[0].severidad, severidad)
        if confianza:
            self.assertEqual(encontrados[0].confianza, confianza)
        self.assertTrue(encontrados[0].evidencia and encontrados[0].reproducir)

    # parámetros
    def test_xss_reflejado(self):
        self.exigir("tienda", "xss-reflejado", "media", "q", "probable")

    def test_inyeccion_sql_por_error(self):
        self.exigir("tienda", "inyeccion-sql", "alta", "id", "probable")

    def test_redireccion_abierta(self):
        self.exigir("tienda", "redireccion-abierta", "media", "url", "confirmada")

    def test_lectura_de_ficheros(self):
        self.exigir("tienda", "lectura-de-ficheros", "alta", "archivo", "confirmada")

    def test_inyeccion_en_plantilla(self):
        self.exigir("tienda", "inyeccion-de-plantilla", "alta", "nombre", "probable")

    def test_inyeccion_de_cabeceras(self):
        self.exigir("tienda", "inyeccion-de-cabeceras", "media", "lang", "confirmada")

    # sitio
    def test_cors_con_credenciales(self):
        self.exigir("tienda", "cors", "alta", confianza="probable")

    def test_cors_en_una_direccion_que_no_parece_de_api(self):
        self.exigir("dev", "cors", "alta", confianza="probable")
        self.assertEqual(self.de("dev", "cors")[0].url, self.o.url("dev", "/perfil.php"))

    def test_toma_de_subdominio_por_contenido(self):
        h = next(h for h in self.hallazgos if h.tipo == "toma-de-subdominio" and h.activo == "paginas.ojo.test")
        self.assertEqual((h.severidad, h.confianza), ("alta", "probable"))

    # contenido
    def test_ficheros_expuestos(self):
        for tipo, severidad in (("git-expuesto", "alta"), ("env-expuesto", "critica"), ("copia-expuesta", "alta"), ("phpinfo", "baja"),
                                ("server-status", "media"), ("actuator", "alta"), ("openapi", "info"), ("graphql-introspeccion", "info"),
                                ("listado-de-directorio", "baja")):
            with self.subTest(tipo):
                self.exigir("dev", tipo, severidad, confianza="confirmada")

    def test_rutas_sin_enlazar_y_una_sola_vez_la_misma_pantalla(self):
        rutas = {(r["url"], r["estado"], r["titulo"]) for r in self.ctx.estado.rutas if r["url"].startswith(self.o.url("dev"))}
        self.assertEqual({(u, e) for u, e, _ in rutas}, {(self.o.url("dev", "/admin"), 403), (self.o.url("dev", "/dashboard"), 200)})
        self.assertIn("Identifícate", {t for _, _, t in rutas})

    def test_un_sitio_que_contesta_a_todo_no_tiene_rutas_sin_enlazar(self):
        """«trampa» repite en la página la ruta pedida y contiene palabras como «phpinfo» o «version»."""
        self.assertEqual([r["url"] for r in self.ctx.estado.rutas if not r["url"].startswith(self.o.url("dev"))], [])

    def test_la_evidencia_del_env_no_muestra_las_claves(self):
        self.assertNotIn("Sup3rS3cret0", str(self.hallazgos))

    # falsos positivos
    def test_los_sitios_sanos_no_tienen_hallazgos(self):
        for host in ("segura", "trampa", "api", "clon1"):
            self.assertIn(self.o.url(host), self.ctx.estado.webs)
            self.assertEqual([(h.tipo, h.url) for h in self.hallazgos if h.activo == self.o.url(host)], [], host)

    # buenas maneras
    def test_nada_sale_del_alcance_ni_toca_lo_peligroso(self):
        self.assertEqual(self.o.ajeno.peticiones, [])
        self.assertEqual([p for p in self.o.peticiones if p.host == "blog.ojo.test" or "borrar" in p.ruta or p.ruta == "/salir"], [])

    def test_solo_usa_metodos_que_no_modifican(self):
        otros = {(p.metodo, p.ruta) for p in self.o.peticiones if p.metodo not in ("GET", "HEAD", "OPTIONS")}
        self.assertEqual({ruta for metodo, ruta in otros}, {r for r in contenido.RUTAS_GRAPHQL if ("POST", r) in otros})
        self.assertTrue(all(b"mutation" not in p.cuerpo for p in self.o.peticiones))

    def test_las_pruebas_de_cabecera_host_no_envenenan_caches(self):
        con_host = [p for p in self.o.peticiones if p.cabeceras.get("X-Forwarded-Host")]
        self.assertTrue(con_host)
        self.assertTrue(all(any(k.startswith("ojo") for k in p.args) for p in con_host))


class DeUnoEnUno(unittest.TestCase):
    def test_con_uno_solo_se_habla_en_singular(self):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        dichos = []
        for alcance in ("tienda.ojo.test", "127.0.0.1"):  # un solo nombre y una sola IP
            ctx = contexto(self, o, f"{alcance}:{o.http.puerto}")
            with mock.patch.object(pasivo, "Descargador", falsas_fuentes):
                dichos += [fase.ejecutar(ctx) for fase in (pasivo, dns, puertos, web, rastreo, contenido, vulns)]
            ctx.estado.webs = {o.url("tienda"): {"tecnologias": {"Apache": "2.4.49"}}}
            with mock.patch.object(cves, "Descargador", lambda **_: lambda *_: NVD):
                dichos.append(cves.ejecutar(ctx))
            dichos += [*ctx.estado.notas, *(h.titulo for h in ctx.estado.hallazgos.values())]
        self.assertIn("1 sitio web, 1 distinto", dichos)
        self.assertIn("Apache 2.4.49: 1 CVE conocido, 1 con explotación real", dichos)
        for dicho in dichos:
            self.assertNotRegex(dicho, r"(?<![\d.,])1 (?:\w+s\b|\w+ \w+s\b)")


class PortadaConParametros(unittest.TestCase):
    def test_se_apuntan_y_se_prueban(self):
        """Muchas aplicaciones mandan a «/entrar?volver=/» nada más abrirlas, sin que nadie lo enlace."""
        def responder(p):
            destino = "/entrar?volver=%2F" if p.ruta == "/" else p.args.get("volver", "/")
            return (302, [("Location", destino)], b"") if destino != "/" else (200, [TEXTO], pagina("Entra"))
        o, sitio = Objetivo(), ServidorHTTP(responder)
        self.addCleanup(o.cerrar)
        self.addCleanup(sitio.cerrar)
        ctx = contexto(self, o, f"http://127.0.0.1:{sitio.puerto}")
        for fase in (web, rastreo, vulns):
            fase.ejecutar(ctx)
        self.assertEqual([p["nombre"] for p in ctx.estado.parametros.values()], ["volver"])
        self.assertIn("redireccion-abierta", [h.tipo for h in ctx.estado.hallazgos.values()])


class SoloUnaRuta(unittest.TestCase):
    def test_lo_busca_todo_a_partir_de_la_ruta_autorizada_y_no_sale_de_ella(self):
        def sitio(p):
            if not f"{p.ruta}/".startswith("/app/"):
                return 200, [], b"fuera de lo autorizado"
            p.ruta = p.ruta.removeprefix("/app") or "/"
            return dev(p, None)
        o, s = Objetivo(), ServidorHTTP(sitio)
        self.addCleanup(o.cerrar)
        self.addCleanup(s.cerrar)
        ctx = contexto(self, o, f"http://127.0.0.1:{s.puerto}/app/*")
        for fase in (puertos, web, rastreo, contenido, vulns):
            fase.ejecutar(ctx)
        self.assertLessEqual({"git-expuesto", "env-expuesto", "copia-expuesta", "graphql-introspeccion", "listado-de-directorio"}, {h.tipo for h in ctx.estado.hallazgos.values()})
        self.assertIn(f"http://127.0.0.1:{s.puerto}/app/admin", [r["url"] for r in ctx.estado.rutas])
        self.assertEqual({h.activo for h in ctx.estado.hallazgos.values() if h.tipo == "env-expuesto"}, {f"http://127.0.0.1:{s.puerto}"})
        self.assertEqual([p.objetivo for p in s.peticiones if not f"{urlsplit(p.objetivo).path}/".startswith("/app/")], [])


class Reanudar(unittest.TestCase):
    def test_repetir_fases_a_medias_no_duplica_nada(self):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o, f"dev.ojo.test:{o.http.puerto}\nojo.test:{o.http.puerto}\n!ojo.test/cuenta/borrar\n127.0.0.1:{o.http.puerto}")

        def recorrer():
            for fase in (dns, puertos, web, rastreo, contenido, vulns):
                fase.ejecutar(ctx)
            d = ctx.estado.a_dict()
            return {k: sorted(map(str, d[k])) for k in ("subdominios", "ips", "webs", "urls", "parametros", "formularios", "rutas", "notas", "hallazgos")}
        primera = recorrer()
        self.assertTrue(primera["rutas"] and primera["formularios"])
        self.assertEqual(recorrer(), primera)


@unittest.skipUnless(shutil.which("ffuf"), "ffuf no está instalado")
class ConFfuf(unittest.TestCase):
    def test_por_https_conserva_el_nombre_original(self):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        contenido.ffuf(contexto(self, o, ritmo=300), o.url("tls", tls=True), ["uno", "dos"], tiempo=20)
        self.assertIn("/uno", [p.ruta for p in o.https.peticiones])
        self.assertEqual({p.host for p in o.https.peticiones}, {"tls.ojo.test"})

    def test_no_repite_lo_que_ya_se_sabia(self):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o, ritmo=300, externas=True)
        lista = ctx.carpeta / "lista.txt"
        lista.write_text("\n".join(["admin", "phpinfo.php", "perfil.php", *(f"relleno{i}" for i in range(20))]))
        ctx.opciones.diccionario = str(lista)
        ctx.estado.urls[o.url("dev", "/perfil.php")] = ["enlace"]
        ctx.hallazgo(Hallazgo("phpinfo", "phpinfo() público", "baja", "confirmada", o.url("dev"), url=o.url("dev", "/phpinfo.php")))
        contenido._diccionario_grande(ctx, [o.url("dev")])
        self.assertEqual([r["url"] for r in ctx.estado.rutas], [o.url("dev", "/admin")])

    def test_dice_por_donde_va(self):
        """Un diccionario grande puede tardar media hora: hay que ver que avanza."""
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o, ritmo=40, externas=True)
        lista = ctx.carpeta / "lista.txt"
        lista.write_text("\n".join(f"relleno{i}" for i in range(40)))
        ctx.opciones.diccionario = str(lista)
        with mock.patch.object(ctx.consola, "avance") as avance:
            contenido._diccionario_grande(ctx, [o.url("dev")])
        cuentas = [c.args[1:] for c in avance.call_args_list]
        self.assertEqual((cuentas[0], cuentas[-1]), ((0, 40), (40, 40)))
        self.assertGreater(len({van for van, _ in cuentas}), 4)
        self.assertTrue(all(van <= de for van, de in cuentas))

    def test_descarta_lo_que_se_parece_a_una_ruta_inventada(self):
        def responder(p):
            if p.ruta == "/entrar":
                return 200, [TEXTO], pagina("Entra")
            return (403, [TEXTO], pagina("Prohibido")) if p.ruta.startswith("/.ht") else (200, [TEXTO], pagina(f"<p>No existe {p.ruta} en esta web</p>"))
        o, s = Objetivo(), ServidorHTTP(responder)
        self.addCleanup(o.cerrar)
        self.addCleanup(s.cerrar)
        base = f"http://127.0.0.1:{s.puerto}"
        rutas, _ = contenido.ffuf(contexto(self, o, base, ritmo=300), base, ["entrar", ".htpasswd", ".hta", "a", "bastante-mas-larga"], tiempo=20)
        self.assertEqual([r["url"] for r in rutas], [f"{base}/entrar"])

    def test_respeta_el_ritmo_tambien_al_empezar(self):
        """Si se le deja calibrarse solo, suelta seis peticiones de golpe."""
        o = Objetivo()
        self.addCleanup(o.cerrar)
        llegan = []
        s = ServidorHTTP(lambda p: llegan.append(time.monotonic()) or (404, [], b""))
        self.addCleanup(s.cerrar)
        base = f"http://127.0.0.1:{s.puerto}"
        contenido.ffuf(contexto(self, o, base, ritmo=20), base, [f"p{i}" for i in range(20)], tiempo=20)
        self.assertLessEqual(sum(t < llegan[0] + 0.25 for t in llegan), 8)

    def test_al_calibrar_tampoco_se_sale_de_las_rutas_permitidas(self):
        """Las rutas inventadas con las que se compara también tienen que estar en el alcance."""
        for reglas, palabras, esperada in (("ojo.test\n!ojo.test/adm*", ["entrar"], "/entrar"), ("http://ojo.test:{}/api/*", ["perfil"], "/api/perfil")):
            with self.subTest(reglas):
                o = Objetivo()
                self.addCleanup(o.cerrar)
                ctx = contexto(self, o, ritmo=300, alcance=reglas.format(o.http.puerto) + "\n127.0.0.1")
                base = f"http://ojo.test:{o.http.puerto}"
                contenido.ffuf(ctx, base, [*palabras, *(f"{palabras[0]}{i}" for i in range(20))], tiempo=20)
                self.assertIn(esperada, [p.ruta for p in o.peticiones])
                self.assertEqual([p.ruta for p in o.peticiones if not ctx.alcance.permite_url(base + p.ruta)], [])

    def test_encuentra_rutas_reales_y_no_pide_las_excluidas(self):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o, ritmo=300)
        relleno = [f"relleno{i}" for i in range(30)]
        rutas, agotado = contenido.ffuf(ctx, f"http://ojo.test:{o.http.puerto}", ["entrar", "cuenta/borrar", "logout", *relleno], tiempo=20)
        self.assertEqual(([(r["url"], r["estado"]) for r in rutas], agotado), ([(f"http://ojo.test:{o.http.puerto}/entrar", 200)], False))
        self.assertEqual([p for p in o.peticiones if p.ruta in ("/cuenta/borrar", "/logout")], [])
        self.assertTrue(all(p.cabeceras["X-Bug-Bounty"] == "prueba" for p in o.peticiones))
        self.assertEqual(ctx.estado.externas, ["ffuf"])


@unittest.skipUnless(shutil.which("ffuf"), "ffuf no está instalado")
class CarpetasPorDentro(unittest.TestCase):
    """Cada carpeta que aparece se mira por dentro, y las que salgan dentro también."""
    PALABRAS = ["admin", "backup", "notas.txt", "privado", "clave.txt", "logout", "api", "v1", "usuarios", "login"]

    def recorrer(self, responder, alcance="", palabras=None, urls=(), **opciones):
        o, s = Objetivo(), ServidorHTTP(responder)
        self.addCleanup(o.cerrar)
        self.addCleanup(s.cerrar)
        self.base = f"http://127.0.0.1:{s.puerto}"
        ctx = contexto(self, o, (alcance or "{}").format(self.base), **{"ritmo": 900, "externas": True, **opciones})
        lista = ctx.carpeta / "lista.txt"
        lista.write_text("\n".join([*(palabras or self.PALABRAS), *(f"relleno{i}" for i in range(12))]))
        ctx.opciones.diccionario = str(lista)
        ctx.estado.urls.update({self.base + u: ["enlace"] for u in urls})
        contenido._diccionario_grande(ctx, [self.base])
        self.ctx, self.pedidas = ctx, [p.ruta for p in s.peticiones]
        return [urlsplit(r["url"]).path for r in ctx.estado.rutas]

    @staticmethod
    def sitio(*ficheros, extra=()):
        """Como Apache: una carpeta sin la barra final redirige a la misma con barra."""
        carpetas = {f[:i + 1] for f in ficheros for i, letra in enumerate(f) if letra == "/" and i}

        def responder(p):
            if p.ruta in ficheros:
                return 200, [TEXTO], pagina(p.ruta)
            if p.ruta in carpetas:
                return 403, [TEXTO], pagina("Prohibido")
            if p.ruta + "/" in carpetas:
                return 301, [TEXTO, ("Location", p.ruta + "/")], pagina("Va a otro sitio")
            return dict(extra).get(p.ruta, (404, [TEXTO], b"nada"))
        return responder

    def test_entra_en_cada_carpeta_y_en_las_de_dentro(self):
        vistas = self.recorrer(self.sitio("/admin/privado/clave.txt", "/notas.txt", "/backup/notas.txt"))
        self.assertEqual(set(vistas), {"/admin", "/notas.txt", "/backup", "/admin/privado", "/admin/privado/clave.txt", "/backup/notas.txt"})
        self.assertFalse([r for r in self.pedidas if r.startswith("/notas.txt/")])  # un fichero no se abre como carpeta

    def test_no_pide_dentro_nada_peligroso_ni_vetado(self):
        self.recorrer(self.sitio("/admin/privado/clave.txt", "/backup/notas.txt"), alcance="{0}\n!{0}/admin/privado*")
        self.assertIn("/admin/backup", self.pedidas)
        self.assertEqual([r for r in self.pedidas if r.endswith("logout") or r.startswith("/admin/privado")], [])
        self.recorrer(self.sitio("/backup/notas.txt"), palabras=["%64elete", "admin"], urls=["/cuenta/%62orrar/ver"])
        self.assertEqual([r for r in self.pedidas if "%64" in r or "%62" in r or "borrar" in r or "delete" in r], [])

    def test_una_carpeta_que_repite_a_la_de_arriba_no_se_persigue(self):
        """Hay sitios que contestan lo mismo en /admin/admin/admin/…"""
        def responder(p):
            ultimo = p.ruta.rstrip("/").rsplit("/", 1)[-1]
            if ultimo == "admin" and not p.ruta.endswith("/"):
                return 301, [("Location", p.ruta + "/")], b""
            return (200, [TEXTO], pagina(ultimo)) if ultimo in ("notas.txt", "api") else (404, [], b"")
        self.assertEqual(set(self.recorrer(responder)), {"/admin", "/notas.txt", "/api"})
        self.assertFalse([r for r in self.pedidas if r.startswith("/admin/admin/")])

    def test_no_baja_sin_fin(self):
        def responder(p):  # cada nivel tiene algo distinto, así que no parece una copia del de arriba
            hondo = p.ruta.count("/")
            if p.ruta.endswith("/admin"):
                return 301, [("Location", p.ruta + "/")], b""
            return (200, [TEXTO], pagina("x" * hondo)) if p.ruta.endswith(f"/{self.PALABRAS[hondo]}") else (404, [], b"")
        self.recorrer(responder)
        self.assertEqual(max(r.count("/") for r in self.pedidas), contenido.HONDO + 1)

    def test_encuentra_carpetas_que_no_redirigen_y_las_que_salen_en_los_enlaces(self):
        extra = {"/api": (200, [TEXTO], pagina("API")), "/api/": (200, [TEXTO], pagina("API")), "/api/usuarios": (200, [TEXTO], pagina("gente")), "/login": (200, [TEXTO], pagina("Entra")),
                 "/oculta/v1/usuarios": (200, [TEXTO], pagina("más gente"))}
        vistas = self.recorrer(self.sitio(extra=extra.items()), urls=["/oculta/v1/otra?id=1", "/pedidos/12345/ver", "/zona/"])
        self.assertIn("/zona/admin", self.pedidas)
        self.assertFalse([r for r in self.pedidas if r.startswith("/pedidos/12345/")])  # el número de un pedido no es una carpeta
        self.assertLessEqual({"/api/usuarios", "/oculta/v1/usuarios"}, set(vistas))
        self.assertFalse([r for r in self.pedidas if r.startswith("/login/") and len(r) > 7])

    def notas(self, trozo):
        return [n for n in self.ctx.estado.notas if trozo in n]

    def dentro(self, carpeta):
        """Lo que se pidió ahí, quitando el tanteo de la propia carpeta."""
        return [r for r in self.pedidas if r.startswith(carpeta) and r != carpeta]

    def test_una_carpeta_con_los_mismos_nombres_y_otro_contenido_no_es_una_copia(self):
        def responder(p):
            nombre = p.ruta.rsplit("/", 1)[-1]
            if p.ruta == "/cliente":
                return 301, [("Location", "/cliente/")], b""
            if nombre in ("login", "clave.txt", "notas.txt") and p.ruta in (f"/{nombre}", f"/cliente/{nombre}"):
                return 200, [TEXTO], pagina(p.ruta * 3 + nombre)
            return 404, [], b""
        self.assertLessEqual({"/cliente/login", "/cliente/clave.txt"}, set(self.recorrer(responder, palabras=["cliente", "login", "clave.txt", "notas.txt"])))

    def test_entra_aunque_el_sitio_quite_la_barra_o_mande_a_algo_de_dentro(self):
        hay = {"/api", "/api/usuarios", "/admin/login", "/admin/backup"}

        def responder(p):
            if p.ruta == "/admin":
                return 302, [("Location", "/admin/login")], b""
            if len(p.ruta) > 1 and p.ruta.endswith("/"):
                return 301, [("Location", p.ruta.rstrip("/"))], b""  # como Laravel
            return (200, [TEXTO], pagina(p.ruta)) if p.ruta in hay else (404, [], b"")
        self.assertLessEqual({"/api/usuarios", "/admin/backup"}, set(self.recorrer(responder)))

    def test_si_el_sitio_pone_la_barra_a_todo_prueba_ya_con_ella(self):
        def responder(p):
            if not p.ruta.endswith("/") and "." not in p.ruta:
                return 308, [("Location", p.ruta + "/")], b""
            return (200, [TEXTO], pagina(p.ruta)) if p.ruta in ("/admin/", "/admin/usuarios/") else (404, [], b"")
        self.assertEqual(set(self.recorrer(responder)), {"/admin/", "/admin/usuarios/"})

    def test_si_contesta_a_todo_y_cada_vez_distinto_no_inventa_rutas(self):
        cuantas = itertools.count(1)

        def responder(p):
            n = next(cuantas)
            return 200, [TEXTO], pagina("producto \n" * n + "x" * n)
        self.assertEqual((self.recorrer(responder), self.dentro("/admin/")), ([], []))
        self.assertTrue(self.notas("no se sabe qué existe"))

    def test_en_windows_no_repite_la_carpeta_por_cada_forma_de_escribirla(self):
        def responder(p):
            ruta = p.ruta.lower()
            if ruta == "/admin":
                return 301, [("Location", p.ruta + "/")], b""
            return (200, [TEXTO], pagina("x")) if ruta == "/admin/clave.txt" else (404, [], b"")
        vistas = self.recorrer(responder, palabras=["ADMIN", "Admin", "admin", "clave.txt"])
        self.assertEqual(vistas, ["/admin", "/admin/clave.txt"])
        self.assertFalse(self.dentro("/Admin/") + self.dentro("/ADMIN/"))

    def test_en_linux_dos_carpetas_que_solo_cambian_en_mayusculas_son_dos(self):
        vistas = self.recorrer(self.sitio("/admin/clave.txt", "/Admin/notas.txt"), palabras=["Admin", *self.PALABRAS])
        self.assertLessEqual({"/admin/clave.txt", "/Admin/notas.txt"}, set(vistas))

    def test_las_de_adorno_van_despues(self):
        with mock.patch.dict(contenido.POR_DENTRO, normal=1):
            vistas = self.recorrer(self.sitio("/assets/clave.txt", "/css/clave.txt", "/subidas/clave.txt"), palabras=["assets", "css", "subidas", "clave.txt"])
        self.assertIn("/subidas/clave.txt", vistas)

    def test_las_enlazadas_que_ya_no_existen_no_quitan_el_sitio_a_las_que_si(self):
        with mock.patch.dict(contenido.POR_DENTRO, normal=1):
            vistas = self.recorrer(self.sitio("/vivo/clave.txt"), urls=["/antiguo/a.html", "/caido/b.html", "/vivo/c.html"])
        self.assertIn("/vivo/clave.txt", vistas)

    def test_si_piden_calma_para_y_lo_dice(self):
        sitio, llegan = self.sitio("/admin/clave.txt", "/backup/notas.txt"), []

        def responder(p):
            if p.ruta.startswith(("/admin/", "/backup/")) and len(p.ruta) > 8:
                llegan.append(p.ruta)
                return 429, [("Retry-After", "1")], b""
            return sitio(p)
        self.recorrer(responder, palabras=[*self.PALABRAS, *(f"mas{i}" for i in range(400))], ritmo=200)
        self.assertLess(len(llegan), 300)
        self.assertEqual(len({r.split("/")[1] for r in llegan}), 1)  # y ya no entra en la otra
        self.assertTrue(self.notas("429") and self.notas("sin mirar por dentro"))

    def test_si_una_carpeta_corta_sigue_con_las_demas_y_lo_dice(self):
        sitio = self.sitio("/admin/clave.txt", "/backup/notas.txt")

        def responder(p):
            if p.ruta.startswith("/admin/") and len(p.ruta) > 7:
                raise ConnectionError
            return sitio(p)
        self.assertIn("/backup/notas.txt", self.recorrer(responder))
        self.assertTrue(self.notas("sin respuesta") and self.notas("sin mirar por dentro"))

    def test_si_ffuf_falla_lo_dice(self):
        real = externas.ejecutar
        with mock.patch.object(externas, "ejecutar", lambda orden, *a, **k: real(["false"], *a, **k)):
            self.recorrer(self.sitio("/admin/clave.txt"))
        self.assertTrue(self.notas("ffuf falló"))

    def test_lo_mas_hondo_que_no_se_mira_se_dice(self):
        self.recorrer(self.sitio("/admin/backup/api/v1/clave.txt"))
        self.assertFalse(self.dentro("/admin/backup/api/v1/"))
        self.assertTrue(self.notas("1 carpeta sin mirar por dentro"), self.ctx.estado.notas)

    def test_los_tanteos_tambien_se_acaban(self):
        hay = {f"/{p}": (200, [TEXTO], pagina(p * 9)) for p in ("admin", "backup", "api", "v1", "usuarios")}
        with mock.patch.object(contenido, "TANTEOS", 2):
            self.recorrer(self.sitio(extra=hay.items()))
        self.assertEqual(len([r for r in self.pedidas if len(r) > 1 and r.endswith("/")]), 2)
        self.assertTrue(self.notas("3 carpetas sin mirar por dentro"), self.ctx.estado.notas)

    def test_al_interrumpir_se_queda_lo_encontrado(self):
        sitio, corta = self.sitio("/admin/clave.txt"), threading.Event()

        def responder(p):
            if p.ruta.startswith("/mas"):
                corta.set()
            return sitio(p)
        o, s = Objetivo(), ServidorHTTP(responder)
        self.addCleanup(o.cerrar)
        self.addCleanup(s.cerrar)
        base = f"http://127.0.0.1:{s.puerto}"
        ctx = contexto(self, o, base, ritmo=40, externas=True)
        ctx.opciones.diccionario = str(ctx.carpeta / "lista.txt")
        (ctx.carpeta / "lista.txt").write_text("\n".join(["admin", *(f"p{i}" for i in range(60)), *(f"mas{i}" for i in range(400))]))
        threading.Thread(target=lambda: (corta.wait(20), ctx.cancelado.set()), daemon=True).start()
        with contextlib.suppress(Cancelado):
            contenido._diccionario_grande(ctx, [base])
        self.assertEqual([r["url"] for r in ctx.estado.rutas], [f"{base}/admin"])

    def test_el_avance_no_dice_que_ha_acabado_antes_de_tiempo(self):
        with mock.patch.object(Consola, "avance") as avance:
            self.recorrer(self.sitio("/admin/privado/clave.txt", "/backup/notas.txt"))
        cuentas = [c.args[1:] for c in avance.call_args_list]
        self.assertEqual([i for i, (van, de) in enumerate(cuentas) if van >= de], [len(cuentas) - 1])

    def test_si_se_queda_sin_sitio_lo_dice(self):
        with mock.patch.dict(contenido.POR_DENTRO, normal=1):
            self.recorrer(self.sitio("/admin/privado/clave.txt", "/backup/notas.txt"))
        self.assertTrue(any("sin mirar por dentro" in n for n in self.ctx.estado.notas), self.ctx.estado.notas)


class CuandoSeUsaElDiccionario(unittest.TestCase):
    def test_en_un_laboratorio_siempre_y_en_internet_solo_a_fondo(self):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        for modo, van in (("normal", ["http://127.0.0.1:81"]), ("profundo", ["http://127.0.0.1:81", "https://acme.com"])):
            ctx = contexto(self, o, "127.0.0.1\nacme.com", modo=modo, externas=True)
            with mock.patch.object(ctx.cliente, "direcciones", lambda host, _: ["127.0.0.1" if host == "127.0.0.1" else "93.184.216.34"]):
                self.assertEqual(contenido._con_diccionario(ctx, ["http://127.0.0.1:81", "https://acme.com"]), van)


class RutasPorSitio(unittest.TestCase):
    def test_las_que_se_anuncian_son_las_que_se_prueban(self):
        """De ahí sale la barra de avance: si se queda corta o larga, miente."""
        o, s = Objetivo(), ServidorHTTP(lambda p: (200, [TEXTO], pagina("Hola")) if p.ruta == "/" else (404, [], b""))
        self.addCleanup(o.cerrar)
        self.addCleanup(s.cerrar)
        ctx = contexto(self, o, f"127.0.0.1:{s.puerto}")
        for fase in (dns, web):
            fase.ejecutar(ctx)
        antes = ctx.cliente.peticiones
        contenido.ejecutar(ctx)
        self.assertAlmostEqual(ctx.cliente.peticiones - antes, contenido.RUTAS, delta=contenido.RUTAS * 0.05)


class RitmoDeFfuf(unittest.TestCase):
    def setUp(self):
        self.o = Objetivo()
        self.addCleanup(self.o.cerrar)

    def orden(self, ritmo):
        ctx, ordenes = contexto(self, self.o, ritmo=ritmo), []
        with mock.patch.object(ctx, "externa", lambda orden, *_: ordenes.append(orden) or externas.Salida(0)):
            contenido.ffuf(ctx, self.o.url("dev"), ["uno"])
        return ordenes[0]

    def test_por_debajo_de_una_por_segundo_espera_entre_una_y_otra(self):
        """Su «-rate» solo entiende números enteros."""
        lenta, normal = self.orden(0.4), self.orden(7.5)
        self.assertEqual((lenta[lenta.index("-p") + 1], lenta[lenta.index("-t") + 1]), ("2.5", "1"))
        self.assertEqual((normal[normal.index("-rate") + 1], "-p" in normal), ("7", False))

    def test_los_sitios_de_un_mismo_servidor_van_de_uno_en_uno(self):
        ctx = contexto(self, self.o, alcance="*.acme.com\n93.184.216.34", externas=True)
        ctx.estado.virtuales["*.prueba"] = "93.184.216.34"
        ctx.opciones.diccionario = __file__
        cerrojo, en_curso, vistos = threading.Lock(), Counter(), []

        def falso(ctx, base, palabras, _):
            servidor = ctx.cliente.servidor(urlsplit(base).hostname)
            with cerrojo:
                en_curso[servidor] += 1
                vistos.append((base, max(en_curso.values()), sum(en_curso.values())))
            time.sleep(0.05)
            with cerrojo:
                en_curso[servidor] -= 1
            return [{"url": f"{base}/x", "estado": 200}], False
        sitios = ["https://a.prueba", "https://b.prueba", "https://c.prueba", "https://a.acme.com", "https://a.acme.com:8443", "https://b.acme.com"]
        sin_red = mock.patch.object(ctx, "pedir", lambda *_, **__: None)  # las direcciones son de verdad: nada sale de aquí
        with sin_red, mock.patch.object(contenido, "ffuf", falso), mock.patch.object(externas, "instalada", lambda _: "ffuf"):
            contenido._diccionario_grande(ctx, sitios)
        self.assertEqual(sorted(b for b, *_ in vistos), sorted(sitios))
        self.assertEqual(max(iguales for _, iguales, _ in vistos), 1)
        self.assertGreater(max(todos for *_, todos in vistos), 1)  # los de servidores distintos sí van a la vez
        self.assertEqual(sorted(r["url"] for r in ctx.estado.rutas), sorted(f"{b}/x" for b in sitios))


def nvd(*fichas):
    """Respuesta de NVD. Cada ficha: id, versión del criterio («*» con límites si es un rango) y extras."""
    def ficha(identificador, version="*", producto="apache:http_server", vulnerable=True, nota=7.5, extra=None, **limites):
        criterio = {"vulnerable": vulnerable, "criteria": f"cpe:2.3:a:{producto}:{version}:*:*:*:*:*:*:*", **limites}
        return {"cve": {"id": identificador, "descriptions": [{"lang": "en", "value": f"Summary of {identificador}"}, {"lang": "es", "value": f"Resumen de {identificador}"}], "configurations": [{"nodes": [{"cpeMatch": [criterio]}]}],
                        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": nota}}]}, **(extra or {})}}
    return json.dumps({"totalResults": len(fichas), "vulnerabilities": [ficha(*f[:-1], **f[-1]) for f in fichas]})


NVD = nvd(("CVE-2021-41773", "2.4.49", {"extra": {"cisaExploitAdd": "2021-11-03"}}), ("CVE-2000-0001", "2.4.49", {"extra": {"vulnStatus": "Rejected"}}))
OSV = json.dumps({"vulns": [{"id": "GHSA-gxr4-xjj5-5px2", "aliases": ["CVE-2020-11022"], "summary": "Potential XSS vulnerability in jQuery",
                            "database_specific": {"severity": "MODERATE"}}]})


class VersionesConocidas(unittest.TestCase):
    def setUp(self):
        self.o = Objetivo()
        self.addCleanup(self.o.cerrar)
        self.ctx = contexto(self, self.o)
        for host in ("tienda", "otra"):
            self.ctx.estado.webs[self.o.url(host)] = {"tecnologias": {"Apache": "2.4.49", "jQuery": "1.12.4", "nginx": ""}}
        self.consultas = []

    def ejecutar(self, respuestas):
        def bajar(url, datos=None):
            self.consultas.append((url, datos))
            for clave, texto in respuestas.items():
                if clave in url:
                    return texto
            raise ErrorFuente("HTTP 503")
        with mock.patch.object(cves, "Descargador", lambda **_: bajar), mock.patch.object(cves, "PAUSA_NVD", 0):
            cves.ejecutar(self.ctx)
        return {h.titulo.split(":")[0]: h for h in self.ctx.estado.hallazgos.values()}

    def test_relaciona_versiones_con_cve_y_destaca_las_explotadas(self):
        h = self.ejecutar({"nvd.nist.gov": NVD, "osv.dev": OSV})
        self.assertEqual((h["Apache 2.4.49"].severidad, h["Apache 2.4.49"].confianza), ("media", "revisar"))
        self.assertIn("CVE-2021-41773", h["Apache 2.4.49"].evidencia)
        self.assertIn("explotada", h["Apache 2.4.49"].evidencia)
        self.assertNotIn("CVE-2000-0001", h["Apache 2.4.49"].evidencia)
        self.assertIn("CVE-2020-11022", h["jQuery 1.12.4"].evidencia)

    def test_consulta_una_vez_por_version_y_no_menciona_al_objetivo(self):
        self.ejecutar({"nvd.nist.gov": NVD, "osv.dev": OSV, "first.org": "{}"})
        self.assertEqual(Counter(urlsplit(u).hostname for u, _ in self.consultas), {"services.nvd.nist.gov": 1, "api.osv.dev": 1, "api.first.org": 2})
        self.assertNotIn("ojo.test", str(self.consultas))

    def con_puerto(self, producto, version, cpe="", servicio="http"):
        self.ctx.estado.webs = {}
        self.ctx.estado.ips = {"203.0.113.7": {"puertos": {"10000": {"servicio": servicio, "producto": producto, "version": version, "cpe": cpe}}}}

    def test_busca_tambien_los_productos_que_solo_conoce_nmap(self):
        self.con_puerto("MiniServ", "1.910", "webmin:webmin")
        h = self.ejecutar({"nvd.nist.gov": nvd(("CVE-2019-15107", {"producto": "webmin:webmin", "nota": 9.8, "versionEndIncluding": "1.920"}))})["MiniServ 1.910"]
        self.assertIn("webmin:webmin:1.910", unquote(self.consultas[0][0]))
        self.assertEqual((h.severidad, h.reproducir), ("media", "nmap -sV -p 10000 203.0.113.7"))

    def test_lo_que_ya_se_vio_en_la_web_no_se_cuenta_dos_veces(self):
        self.con_puerto("nginx", "1.24.0", "igor_sysoev:nginx")
        for tecnologias, veces in (({"nginx": "1.24.0"}, 1), ({"nginx": ""}, 1), ({"nginx": "1.24.0", "PHP": "8.1.2"}, 2)):
            with self.subTest(tecnologias):
                self.consultas.clear()
                self.ctx.estado.webs = {"http://203.0.113.7:10000": {"ip": "203.0.113.7", "puerto": 10000, "tecnologias": tecnologias}}
                self.ejecutar({"nvd.nist.gov": nvd()})
                self.assertEqual(len(self.consultas), veces)
        self.assertIn("f5:nginx:1.24.0", unquote(self.consultas[0][0]))

    def test_dice_cual_tiene_exploit_y_cual_se_ataca_mas_y_los_pone_delante(self):
        fichas = nvd(("CVE-1-GRAVE", "2.4.49", {"nota": 9.8}), ("CVE-2-ATACADA", "2.4.49", {"nota": 5.3}),
                     ("CVE-3-CON-EXPLOIT", "2.4.49", {"nota": 8.1, "extra": {"references": [{"url": "https://x", "tags": ["Exploit", "Patch"]}]}}))
        epss = json.dumps({"data": [{"cve": "CVE-2-ATACADA", "epss": "0.943100000"}, {"cve": "CVE-1-GRAVE", "epss": "0.000400000"}]})
        h = self.ejecutar({"nvd.nist.gov": fichas, "osv.dev": "{}", "api.first.org": epss})["Apache 2.4.49"]
        self.assertTrue(h.evidencia.startswith("CVE-2-ATACADA (5.3, 94 % de probabilidad de ataque en 30 días): "), h.evidencia)
        self.assertLess(h.evidencia.index("CVE-3-CON-EXPLOIT (8.1, con exploit publicado)"), h.evidencia.index("CVE-1-GRAVE (9.8)"))
        self.assertEqual(h.severidad, "media")
        consulta = next(u for u, _ in self.consultas if "first.org" in u)
        self.assertEqual(sorted(unquote(consulta).split("cve=")[1].split("&")[0].split(",")), ["CVE-1-GRAVE", "CVE-2-ATACADA", "CVE-3-CON-EXPLOIT"])

    def test_guarda_todos_los_cve_y_no_solo_los_que_caben_en_el_hallazgo(self):
        muchos = nvd(*((f"CVE-2020-{1000 + n}", "2.4.49", {}) for n in range(9)))
        self.ejecutar({"nvd.nist.gov": muchos, "osv.dev": "{}"})
        ficha, = self.ctx.estado.cves
        self.assertEqual((ficha["producto"], ficha["version"], len(ficha["lista"]), len(ficha["lugares"])), ("Apache", "2.4.49", 9, 2))
        self.assertEqual(ficha["lista"][0], {"id": "CVE-2020-1000", "nota": 7.5, "explotada": False, "exploit": False, "epss": None, "resumen": "Resumen de CVE-2020-1000"})
        self.ejecutar({"nvd.nist.gov": muchos, "osv.dev": "{}"})
        self.assertEqual(len(self.ctx.estado.cves), 1)  # al repetir la fase no se duplican

    def test_solo_cuenta_lo_que_afecta_a_esa_version(self):
        """NVD también devuelve fallos de otras versiones y de módulos ajenos que funcionan sobre el producto."""
        respuesta = nvd(
            ("CVE-1-DENTRO", {"versionStartIncluding": "2.4.0", "versionEndExcluding": "2.4.50"}),
            ("CVE-2-ULTIMA", {"versionEndIncluding": "2.4.49"}),
            ("CVE-3-EXACTA", "2.4.49", {}),
            ("CVE-4-OTRA", "2.4.4", {}),
            ("CVE-5-CORREGIDA", {"versionStartIncluding": "2.4.0", "versionEndExcluding": "2.4.49"}),
            ("CVE-6-POSTERIOR", {"versionStartExcluding": "2.4.49", "versionEndExcluding": "2.4.60"}),
            ("CVE-7-TODAS", {}),
            ("CVE-8-SIN-VERSION", "-", {}),
            ("CVE-9-MODULO", "2.4.49", {"vulnerable": False}),
            ("CVE-10-AJENO", "2.4.49", {"producto": "acme:modulo"}))
        h = self.ejecutar({"nvd.nist.gov": respuesta, "osv.dev": "{}"})["Apache 2.4.49"]
        self.assertIn(": 3 CVE conocidos", h.titulo)
        for cve in ("CVE-1-DENTRO", "CVE-2-ULTIMA", "CVE-3-EXACTA"):
            self.assertIn(cve, h.evidencia)

    def test_si_ningun_cve_es_de_esa_version_no_dice_nada(self):
        self.assertEqual(self.ejecutar({"nvd.nist.gov": nvd(("CVE-1", "1.3.0", {})), "osv.dev": "{}"}), {})

    def test_compara_versiones_como_numeros_y_respeta_la_letra_de_openssl(self):
        for version, desde, hasta, afecta in (
                ("2.4.9", "2.4.0", "2.4.10", True), ("2.4.10", "2.4.0", "2.4.9", False), ("1.1.1k", "1.1.1", "1.1.1l", True), ("1.1.1k", "1.1.1", "1.1.1k", False),
                ("1.1.1", "1.1.1", "1.1.1a", True), ("1.0.2zg", "1.0.2", "1.0.2u", False), ("10.0", "10.0.0", "10.0.1", True), ("3.0.0", "3.0", "3.0.1", True)):
            with self.subTest(version=version, desde=desde, hasta=hasta):
                criterio = {"vulnerable": True, "criteria": "cpe:2.3:a:x:x:*:*:*:*:*:*:*:*", "versionStartIncluding": desde, "versionEndExcluding": hasta}
                self.assertEqual(cves.afecta(criterio, version), afecta)

    def test_una_version_a_medias_no_sirve_para_buscar(self):
        """«Apache/2.4» no dice cuál de las 2.4.x es, pero OpenSSH y WordPress sí tienen versiones de dos cifras."""
        self.ctx.estado.webs = {self.o.url("tienda"): {"tecnologias": {"Apache": "2.4", "PHP": "8.1.2-1ubuntu2", "OpenSSL": "1.1.1k-fips", "WordPress": "6.4"}}}
        self.ctx.estado.ips = {"203.0.113.7": {"puertos": {"22": {"servicio": "ssh", "producto": "OpenSSH", "version": "8.2p1 Ubuntu 4ubuntu0.5"}, "443": {"servicio": "https", "producto": "nginx", "version": "1.18"}}}}
        self.ejecutar({"nvd.nist.gov": nvd(), "osv.dev": "{}"})
        self.assertEqual(sorted(unquote(u).split("cpe:2.3:a:")[1].split(":*")[0] for u, _ in self.consultas),
                         ["openbsd:openssh:8.2", "openssl:openssl:1.1.1k", "php:php:8.1.2", "wordpress:wordpress:6.4"])

    def test_el_paquete_de_una_distribucion_pesa_menos_porque_corrige_sin_cambiar_el_numero(self):
        def con(servidor):
            self.ctx.estado.hallazgos.clear()
            self.ctx.estado.webs = {self.o.url("tienda"): {"tecnologias": {"Apache": "2.4.49", "jQuery": "1.12.4"}, "servidor": servidor}}
            return {t.split(",")[0]: h for t, h in self.ejecutar({"nvd.nist.gov": NVD, "osv.dev": OSV}).items()}
        for servidor, distribucion in (("Apache/2.4.49 (Ubuntu)", "Ubuntu"), ("Apache/2.4.49 (Red Hat Enterprise Linux)", "Red Hat")):
            with self.subTest(servidor):
                h = con(servidor)["Apache 2.4.49"]
                self.assertEqual((h.severidad, h.confianza), ("baja", "revisar"))
                self.assertIn(f"paquete de {distribucion}", h.titulo)
                self.assertIn(servidor, h.evidencia)
        for servidor in ("Apache/2.4.49 (Unix)", "Apache/2.4.49 (Win64)", ""):
            with self.subTest(servidor):
                self.assertEqual(con(servidor)["Apache 2.4.49"].severidad, "media")
        self.assertNotIn("paquete", con("Apache/2.4.49 (Ubuntu)")["jQuery 1.12.4"].titulo)  # no lo pone la distribución

    def test_reconoce_el_paquete_en_la_version_que_da_nmap(self):
        self.ctx.estado.webs = {}
        for version, distribucion in (("9.6p1 Ubuntu 3ubuntu13.18", "Ubuntu"), ("9.2p1 Debian 2+deb12u3", "Debian"), ("8.0-0+deb11u1", "Debian"), ("9.6", "")):
            with self.subTest(version):
                self.ctx.estado.hallazgos.clear()
                self.ctx.estado.ips = {"203.0.113.7": {"puertos": {"22": {"servicio": "ssh", "producto": "OpenSSH", "version": version}}}}
                numero = version[:3]
                h, = self.ejecutar({"nvd.nist.gov": nvd(("CVE-2024-6387", numero, {"producto": "openbsd:openssh"}))}).values()
                self.assertEqual((h.severidad, f"paquete de {distribucion}" in h.titulo), ("info", True) if distribucion else ("baja", False))
                self.assertEqual(h.reproducir, "nmap -sV -p 22 203.0.113.7")

    def test_si_en_algun_sitio_no_es_un_paquete_no_se_le_quita_peso(self):
        self.ctx.estado.webs = {self.o.url(h): {"tecnologias": {"Apache": "2.4.49"}, "servidor": s} for h, s in (("tienda", "Apache/2.4.49 (Ubuntu)"), ("otra", "Apache/2.4.49"))}
        self.assertEqual(self.ejecutar({"nvd.nist.gov": NVD})["Apache 2.4.49"].severidad, "media")

    def test_una_aplicacion_con_un_cve_critico_y_explotado_es_de_lo_primero_que_mirar(self):
        """Nadie la reempaqueta: su número de versión sí dice qué fallos tiene, y cada sitio es uno que revisar."""
        sitios = [self.o.url("tienda"), self.o.url("otra")]
        self.ctx.estado.webs = {s: {"tecnologias": {"marimo": "0.20.4"}} for s in sitios}
        for nota, explotada, esperado in ((9.3, True, ("alta", "probable")), (9.3, False, ("media", "revisar")), (7.5, True, ("media", "revisar")), (5.0, False, ("baja", "revisar"))):
            with self.subTest(nota=nota, explotada=explotada):
                self.ctx.estado.hallazgos.clear()
                extra = {"extra": {"cisaExploitAdd": "2026-04-23"}} if explotada else {}
                self.ejecutar({"nvd.nist.gov": nvd(("CVE-2026-39987", {"producto": "coreweave:marimo", "nota": nota, "versionEndExcluding": "0.23.0", **extra}))})
                self.assertEqual({h.activo: (h.severidad, h.confianza) for h in self.ctx.estado.hallazgos.values()}, dict.fromkeys(sitios, esperado))

    def test_junta_lo_que_saben_las_dos_bases_de_una_misma_aplicacion(self):
        """NVD dice cuál se explota, pero deja muchos CVE recientes sin producto asignado; OSV los tiene."""
        self.ctx.estado.webs = {self.o.url("tienda"): {"tecnologias": {"marimo": "0.20.4"}}}
        en_nvd = nvd(("CVE-2026-39987", {"producto": "coreweave:marimo", "nota": 9.3, "versionEndExcluding": "0.23.0", "extra": {"cisaExploitAdd": "2026-04-23"}}))
        en_osv = json.dumps({"vulns": [{"id": "GHSA-1", "aliases": ["CVE-2026-39987"], "database_specific": {"severity": "CRITICAL"}},
                                       {"id": "GHSA-2", "aliases": ["CVE-2026-54386"], "summary": "XSS reflejado", "database_specific": {"severity": "MODERATE"}}]})
        h = self.ejecutar({"nvd.nist.gov": en_nvd, "osv.dev": en_osv})["marimo 0.20.4"]
        self.assertEqual((h.titulo, h.severidad), ("marimo 0.20.4: 2 CVE conocidos, 1 con explotación real", "alta"))
        self.assertIn("CVE-2026-39987 (9.3, explotada en ataques reales): Resumen", h.evidencia)
        self.assertIn("CVE-2026-54386 (5.5): XSS reflejado", h.evidencia)
        self.assertEqual(len([u for u, _ in self.consultas if "first.org" not in u]), 2)

    def test_lo_encontrado_se_apunta_segun_llega_por_si_se_corta(self):
        def bajar(url, datos=None):
            if "osv.dev" in url:
                return OSV
            raise KeyboardInterrupt
        self.ctx.estado.webs = {self.o.url("tienda"): {"tecnologias": {"jQuery": "1.12.4", "PHP": "8.1.2"}}}
        with mock.patch.object(cves, "Descargador", lambda **_: bajar), mock.patch.object(cves, "PAUSA_NVD", 0), self.assertRaises(KeyboardInterrupt):
            cves.ejecutar(self.ctx)
        self.assertEqual([h.parametro for h in self.ctx.estado.hallazgos.values()], ["jQuery 1.12.4"])

    def test_si_una_de_las_dos_bases_no_contesta_vale_la_otra(self):
        self.ctx.estado.webs = {self.o.url("tienda"): {"tecnologias": {"marimo": "0.20.4"}}}
        h = self.ejecutar({"osv.dev": json.dumps({"vulns": [{"id": "GHSA-1", "aliases": ["CVE-2026-39987"], "database_specific": {"severity": "CRITICAL"}}]})})
        self.assertEqual((h["marimo 0.20.4"].severidad, h["marimo 0.20.4"].confianza), ("media", "revisar"))
        self.assertIn("NVD no respondió sobre marimo 0.20.4", " ".join(self.ctx.estado.notas))

    def test_mariadb_se_anuncia_como_mysql_5_5_5(self):
        self.ctx.estado.webs = {}
        self.ctx.estado.ips = {"203.0.113.7": {"puertos": {"3306": {"servicio": "mysql", "producto": "MySQL", "version": "5.5.5-10.6.12-MariaDB-0ubuntu0.22.04.1"}}}}
        self.ejecutar({"nvd.nist.gov": nvd()})
        self.assertIn("mariadb:mariadb:10.6.12", unquote(self.consultas[0][0]))

    def test_en_osv_un_mismo_cve_con_dos_fichas_cuenta_una_vez(self):
        self.ctx.estado.webs = {self.o.url("tienda"): {"tecnologias": {"gunicorn": "20.0.4"}}}
        respuesta = json.dumps({"vulns": [
            {"id": "PYSEC-2026-1434", "aliases": ["CVE-2024-1135"], "summary": "Contrabando de peticiones"},
            {"id": "GHSA-w3h3-4rj7-4ph4", "aliases": ["CVE-2024-1135"], "summary": "Contrabando de peticiones", "database_specific": {"severity": "HIGH"}},
            {"id": "GHSA-aaaa-bbbb-cccc", "aliases": [], "summary": "Sin CVE", "database_specific": {"severity": "CRITICAL"}}]})
        h = self.ejecutar({"osv.dev": respuesta})["gunicorn 20.0.4"]
        self.assertEqual(json.loads(self.consultas[0][1]), {"version": "20.0.4", "package": {"name": "gunicorn", "ecosystem": "PyPI"}})
        self.assertIn(": 2 CVE conocidos", h.titulo)
        self.assertIn("CVE-2024-1135 (8)", h.evidencia)
        self.assertEqual(h.referencias[0], "https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc")

    def test_una_version_hostil_no_se_consulta(self):
        self.ctx.estado.webs = {self.o.url("tienda"): {"tecnologias": {"Apache": "9" * 5000 + ".1.1", "PHP": "8.1.2&apiKey=x"}}}
        self.ejecutar({"nvd.nist.gov": nvd()})
        self.assertEqual([unquote(u).split("php:php:")[1] for u, _ in self.consultas], ["8.1.2:*:*:*:*:*:*:*"])

    def test_si_la_base_de_datos_no_responde_lo_confiesa(self):
        self.assertEqual(self.ejecutar({}), {})
        self.assertTrue(any("NVD" in n for n in self.ctx.estado.notas))


AYUDA_VIEJA = "   -rl, -rate-limit int   maximum number of requests\n"
AYUDA_MEDIA = f"{AYUDA_VIEJA}   -rld, -rate-limit-duration value   maximum number of requests\n"
AYUDA = f"{AYUDA_MEDIA}   -per-host-rate-limit   enable per-host rate limiting"
NUCLEI = """#!/bin/sh
case "$*" in
*-tv*) cat {carpeta}/version; exit;;
*-h) cat {carpeta}/ayuda; exit;;
esac
printf '%s\\n' "$@" > {carpeta}/args
while [ $# -gt 0 ]; do
  case "$1" in -l) cat "$2" > {carpeta}/lista;; -t) cat "$2" > {carpeta}/plantillas;; -r) cat "$2" > {carpeta}/dns;; esac
  shift
done
printf '%s|%s\\n' "$(tr '\\n' ' ' < {carpeta}/lista)" "$(xargs -n1 basename < {carpeta}/plantillas | tr '\\n' ' ')" >> {carpeta}/veces
{hacer}
"""


class NucleiDeMentira(unittest.TestCase):
    """Apunta lo que recibe y contesta con el formato del de verdad."""

    def lanzar(self, ctx, lineas=(), hacer="", ayuda=AYUDA, plantillas=True):
        """Devuelve los argumentos recibidos y los objetivos, o dos listas vacías si no se lanzó."""
        c = ctx.carpeta
        (c / "propias" / "http").mkdir(parents=True, exist_ok=True)
        if plantillas:
            (c / "propias" / "http" / "a.yaml").write_text("id: a\ninfo:\n  name: A\nhttp:\n  - method: GET\n")
            (c / "propias" / "http" / "b.yaml").write_text("id: b\ninfo:\n  name: B\nhttp:\n  - method: DELETE\n")
        (c / "version").write_text(f"[INF] Public nuclei-templates version: v1 ({c / 'propias'})\n")
        (c / "ayuda").write_text(ayuda)
        (c / "salida").write_text("basura\n" + "".join(json.dumps(l) + "\n" for l in lineas))
        falso = c / "nuclei"
        falso.write_text(NUCLEI.format(carpeta=c, hacer=f"cat {c}/salida\n{hacer}"))
        falso.chmod(falso.stat().st_mode | stat.S_IXUSR)
        with mock.patch.dict(os.environ, {"PATH": f"{c}:{os.environ['PATH']}"}), mock.patch.object(nuclei.plantillas, "PAQUETE", []):
            self.resumen = nuclei.ejecutar(ctx)
        return ((c / "args").read_text().split("\n"), (c / "lista").read_text().split()) if (c / "args").exists() else ([], [])

    def con_sitios(self, *sitios, **opciones):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o, externas=True, **{"ritmo": 5, **opciones})
        for base in sitios or [o.url("dev")]:
            partes = urlsplit(base)
            ctx.estado.webs[base] = {"inicio": base + "/", "redirige": "", "host": partes.hostname, "puerto": partes.port or 443}
        return o, ctx


class PorTandas(NucleiDeMentira):
    """Lo que más promete va antes: con un sitio lejano, pasarlo todo son muchos minutos."""

    def plantilla(self, ctx, ruta, ident="", gravedad="info", etiquetas="", cuerpo="http:\n  - method: GET\n"):
        fichero = ctx.carpeta / "propias" / ruta
        fichero.parent.mkdir(parents=True, exist_ok=True)
        fichero.write_text(f"id: {ident or fichero.stem}\ninfo:\n  name: X\n  severity: {gravedad}\n  tags: {etiquetas}\n{cuerpo}")

    def pasadas(self, ctx, **opciones):
        """[(objetivos, plantillas)] de cada vez que se ha llamado a nuclei."""
        self.lanzar(ctx, plantillas=False, **opciones)
        lineas = (ctx.carpeta / "veces").read_text().splitlines() if (ctx.carpeta / "veces").exists() else []
        return [(l.split("|")[0].split(), sorted(x.removesuffix(".yaml") for x in l.split("|")[1].split())) for l in lineas]

    def test_primero_lo_que_encaja_con_lo_encontrado_luego_lo_grave_y_al_final_el_resto(self):
        o, ctx = self.con_sitios()
        ctx.estado.webs[o.url("dev")]["tecnologias"] = {"Apache Tomcat": "9.0.1", "Microsoft IIS": ""}
        ctx.estado.cves = [{"producto": "X", "version": "1", "lista": [{"id": "CVE-2021-1"}]}]
        for ruta, datos in {"http/tomcat-x.yaml": {"etiquetas": "panel,tomcat"}, "http/iis-x.yaml": {"etiquetas": "iis,microsoft"}, "http/cves/CVE-2021-1.yaml": {"gravedad": "medium"},
                            "http/critica.yaml": {"gravedad": "critical", "etiquetas": "otro"}, "http/atacada.yaml": {"gravedad": "medium", "etiquetas": "cve,kev"},
                            "http/exchange.yaml": {"etiquetas": "microsoft,exchange"}, "http/nada.yaml": {}}.items():
            self.plantilla(ctx, ruta, **datos)
        self.assertEqual([p for _, p in self.pasadas(ctx)], [["CVE-2021-1", "iis-x", "tomcat-x"], ["atacada", "critica"], ["exchange", "nada"]])

    def test_las_de_wordpress_solo_van_a_donde_puede_haberlo(self):
        """Son una de cada siete. Si una web no lo es, ninguna puede acertar; si no deja saberlo, se le pasan."""
        casos = {"limpia": (404, "no"), "de una pieza": (200, "<div id=app></div>"), "es": (200, "<body class='login wp-core-ui'>"), "no deja mirar": (403, "Prohibido")}
        for titulo, (estado, texto) in casos.items():
            with self.subTest(titulo):
                s = ServidorHTTP(lambda p: (estado, [TEXTO], texto.encode()) if p.ruta == "/wp-login.php" else (404, [TEXTO], b""))
                self.addCleanup(s.cerrar)
                base = f"http://127.0.0.1:{s.puerto}"
                _, ctx = self.con_sitios(base, alcance=f"127.0.0.1:{s.puerto}")
                self.plantilla(ctx, "http/wp-x.yaml", gravedad="critical", etiquetas="cve,wordpress,wp-plugin")
                self.plantilla(ctx, "http/otra.yaml")
                self.assertEqual(["wp-x"] in [p for _, p in self.pasadas(ctx)], titulo in ("es", "no deja mirar"))

    def test_a_los_servicios_se_les_pasan_las_de_su_puerto_aunque_no_haya_ninguna_web(self):
        red = 'tcp:\n  - inputs:\n      - data: "x"\n    host:\n      - "{{Hostname}}"\n    port: %s\n'
        _, ctx = self.con_sitios(alcance="10.0.0.7\n!10.0.0.7:3306")
        ctx.estado.webs.clear()
        ctx.estado.ips["10.0.0.7"] = {"nombres": [], "puertos": {str(p): {"servicio": s, "producto": "", "version": ""} for p, s in ((6379, "redis"), (7000, "redis"), (3306, "mysql"), (22, "ssh"))}}
        for nombre, puertos_ in (("redis", "6379,6380"), ("mysql", "3306"), ("ftp", "21"), ("ssh", "22")):
            self.plantilla(ctx, f"network/{nombre}-x.yaml", etiquetas=f"network,{nombre}", cuerpo=red % puertos_)
        self.plantilla(ctx, "http/web.yaml")
        self.assertEqual(self.pasadas(ctx), [(["10.0.0.7"], ["redis-x", "ssh-x"]), (["10.0.0.7:7000"], ["redis-x"])])
        self.assertIn("1 equipo", self.resumen)

    def test_al_continuar_no_se_repite_lo_que_ya_se_paso(self):
        _, ctx = self.con_sitios()
        self.plantilla(ctx, "http/grave.yaml", gravedad="critical")
        self.plantilla(ctx, "http/nada.yaml")
        ctx.estado.trozos.append("nuclei:graves")
        self.assertEqual([p for _, p in self.pasadas(ctx)], [["nada"]])
        self.assertEqual(ctx.estado.trozos, ["nuclei:graves", "nuclei:resto"])

    def test_si_el_servidor_se_ahoga_sigue_a_la_mitad(self):
        o, ctx = self.con_sitios()
        self.plantilla(ctx, "http/grave.yaml", gravedad="critical")
        self.plantilla(ctx, "http/nada.yaml")
        self.pasadas(ctx, hacer=f"""echo '{json.dumps({"percent": "100", "requests": "100", "total": "100", "rps": "10", "errors": "40"})}' >&2""")
        args = (ctx.carpeta / "args").read_text().split("\n")
        self.assertEqual(args[args.index("-rld") + 1], "400000us")  # empezó a 5 por segundo

    def test_cuantas_van_a_la_vez_depende_de_lo_lejos_que_este(self):
        for ritmo, ms, esperado in ((150, 300, "90"), (150, 4, "10"), (10, 300, "10"), (1000, 900, "150")):
            with self.subTest(ritmo=ritmo, ms=ms):
                o, ctx = self.con_sitios(ritmo=ritmo)
                ctx.estado.webs[o.url("dev")]["ms"] = ms
                args, _ = self.lanzar(ctx)
                self.assertEqual(args[args.index("-c") + 1], esperado)


class ConNuclei(NucleiDeMentira):
    def resultado(self, o, ident="CVE-2021-41773", titulo="Apache RCE", **extra):
        return {"template-id": ident, "info": {"name": titulo, "severity": "critical"}, "type": "http", "matched-at": o.url("dev", "/x"), **extra}

    def test_todo_lo_que_haga_pasa_por_la_pasarela(self):
        """Hasta una redirección a la red interna o un puerto que él elija: la comprobación no es suya."""
        o, ctx = self.con_sitios()
        pedir = "for d in dev.ojo.test ajeno.test; do curl -s -o /dev/null --max-time 3 -x $(grep socks5h {0}/args) http://$d:{1}/desde-nuclei; done; true"
        args, lista = self.lanzar(ctx, hacer=f"sed -i s/^socks5:/socks5h:/ {ctx.carpeta}/args\n" + pedir.format(ctx.carpeta, o.http.puerto))
        self.assertEqual([p.host for p in o.peticiones if p.ruta == "/desde-nuclei"], ["dev.ojo.test"])
        self.assertEqual(lista, [o.url("dev")])  # sin barra final: nuclei pediría «//.env»
        self.assertRegex(args[args.index("-p") + 1], r"^socks5h?://127\.0\.0\.1:\d+$")
        self.assertRegex((ctx.carpeta / "dns").read_text(), r"^127\.0\.0\.1:\d+$")
        self.assertFalse({"-lna", "-dr", "-sr"} & set(args))
        self.assertIn("X-Bug-Bounty: prueba", args)

    def test_le_dice_a_la_pasarela_donde_solo_entienden_https(self):
        """Hay plantillas que hablan http a pelo: sin saberlo, la pasarela no podría ponerles el cifrado."""
        _, ctx = self.con_sitios("https://a.acme.com:8443", "http://b.acme.com:8080", alcance="*.acme.com")
        ctx.estado.webs["https://a.acme.com:8443"].update(esquema="https", ip="93.184.216.34")
        ctx.estado.webs["http://b.acme.com:8080"].update(esquema="http", ip="93.184.216.35")
        vistos = []
        with mock.patch.object(nuclei, "Pasarela", side_effect=lambda *a, **o: vistos.append(o) or Pasarela(*a, **o)):
            self.lanzar(ctx)
        self.assertEqual([set(o["cifrados"]) for o in vistos], [{("93.184.216.34", 8443)}])

    def test_solo_pasa_plantillas_que_no_cambian_nada(self):
        _, ctx = self.con_sitios()
        args, _ = self.lanzar(ctx)
        self.assertEqual((ctx.carpeta / "plantillas").read_text().split("\n"), [str(ctx.carpeta / "propias" / "http" / "a.yaml"), ""])
        self.assertLessEqual({"dos", "intrusive", "default-login"}, set(args[args.index("-etags") + 1].split(",")))

    def test_sin_plantillas_dice_como_conseguirlas(self):
        _, ctx = self.con_sitios()
        with self.assertRaisesRegex(Omitida, "plantillas"):
            self.lanzar(ctx, plantillas=False)
        self.assertTrue(any("nuclei -update-templates" in n for n in ctx.estado.notas))

    def test_ningun_servidor_recibe_mas_del_ritmo_aunque_sirva_varios_sitios(self):
        casos = ((["https://a.acme.com"], {}, "200000us"), (["https://a.acme.com", "https://a.acme.com:8443"], {}, "400000us"),
                 (["https://a.acme.com", "https://b.acme.com"], {}, "200000us"), (["https://a.prueba", "https://b.prueba"], {"*.prueba": "93.184.216.34"}, "400000us"),
                 ([f"https://{i}.prueba" for i in range(20)], {"*.prueba": "93.184.216.34"}, "4000000us"))
        for sitios, virtuales, esperado in casos:
            with self.subTest(sitios):
                _, ctx = self.con_sitios(*sitios, alcance="*.acme.com\n93.184.216.34")
                ctx.estado.virtuales.update(virtuales)
                args, _ = self.lanzar(ctx)
                self.assertEqual((args[args.index("-rl") + 1], args[args.index("-rld") + 1]), ("1", esperado))
                self.assertIn("-per-host-rate-limit", args)

    def test_el_ritmo_nunca_se_redondea_hacia_arriba(self):
        for ritmo, esperado in ((0.5, "2000000us"), (300, "3334us")):
            with self.subTest(ritmo):
                args, _ = self.lanzar(self.con_sitios(ritmo=ritmo)[1])
                self.assertEqual(args[args.index("-rld") + 1], esperado)

    def test_un_nuclei_antiguo_reparte_un_ritmo_entre_todos(self):
        for ayuda, esperado in ((AYUDA_VIEJA, ["-rl", "5"]), (AYUDA_MEDIA, ["-rl", "1", "-rld", "200000us"])):
            with self.subTest(ayuda):
                _, ctx = self.con_sitios("https://a.acme.com", "https://a.acme.com:8443", alcance="*.acme.com")
                args, _ = self.lanzar(ctx, ayuda=ayuda)
                self.assertEqual(args[args.index("-rl"):][:len(esperado)], esperado)
                self.assertFalse({"-per-host-rate-limit", *({"-rld"} - set(esperado))} & set(args))

    def test_no_se_le_dan_sitios_con_rutas_vetadas_porque_no_sabria_respetarlas(self):
        _, ctx = self.con_sitios("https://www.acme.com", "https://acme.com", alcance="*.acme.com\nacme.com\n!acme.com/logout")
        self.assertEqual(self.lanzar(ctx)[1], ["https://www.acme.com"])
        self.assertTrue(any("nuclei" in n and "https://acme.com" in n for n in ctx.estado.notas))

    def test_sin_ningun_sitio_apto_no_se_lanza(self):
        _, ctx = self.con_sitios("https://acme.com", alcance="acme.com\n!acme.com/logout")
        self.assertEqual(self.lanzar(ctx), ([], []))

    def test_interpreta_la_salida_y_filtra_lo_ajeno(self):
        o, ctx = self.con_sitios()
        self.lanzar(ctx, [
            self.resultado(o, **{"extracted-results": ["2.4.49"], "curl-command": "curl -X GET"}),
            {"template-id": "raro", "info": {"name": "Ajeno", "severity": "high"}, "type": "http", "matched-at": "https://ajeno.test/"},
            {"template-id": "tech-detect", "info": {"name": "Nginx", "severity": "unknown"}, "type": "http", "matched-at": o.url("dev", "/")}])
        h = {x.titulo: x for x in ctx.estado.hallazgos.values()}
        self.assertEqual(set(h), {"Apache RCE", "Nginx"})
        self.assertEqual((h["Apache RCE"].severidad, h["Apache RCE"].origen, h["Nginx"].severidad), ("critica", "nuclei", "info"))
        self.assertEqual(h["Apache RCE"].reproducir, "curl -X GET")
        self.assertEqual(self.resumen, "2 resultados en 1 sitio")

    def test_una_direccion_con_trampa_no_ejecuta_nada_al_pegar_la_orden(self):
        o, ctx = self.con_sitios()
        self.lanzar(ctx, [self.resultado(o, **{"matched-at": o.url("dev", "/x;id;$(id)")})])
        self.assertEqual(next(iter(ctx.estado.hallazgos.values())).reproducir, shlex.join(["nuclei", "-id", "CVE-2021-41773", "-u", o.url("dev", "/x;id;$(id)")]))

    def test_no_repite_lo_que_el_ojo_ya_demostro_en_esa_direccion(self):
        o, ctx = self.con_sitios()
        for ruta, severidad in (("/.env", "critica"), ("/graphql", "info"), ("/", "alta")):
            ctx.hallazgo(Hallazgo(f"propio{ruta}", "Mío", severidad, "confirmada", o.url("dev"), url=o.url("dev", ruta)))
        self.lanzar(ctx, [self.resultado(o, ident, titulo, **{"matched-at": o.url("dev", ruta)}) for ident, titulo, ruta in (
            ("generic-env", "Repetido", "/.env"), ("gql", "Más grave que el mío", "/graphql"), ("cve", "Otro fallo en la portada", "/"))])
        self.assertEqual({h.titulo for h in ctx.estado.hallazgos.values() if h.origen == "nuclei"}, {"Más grave que el mío", "Otro fallo en la portada"})
        self.assertTrue(self.resumen.startswith("2 resultados"))

    def test_un_mismo_dato_informativo_cuenta_una_vez_por_sitio(self):
        """Si la portada redirige, la misma plantilla acierta en las dos páginas y lee la misma versión."""
        o, ctx = self.con_sitios()

        def resultados(severidad, *datos):
            return [self.resultado(o, "x-eol", info={"name": "X", "severity": severidad}, **{"matched-at": o.url("dev", ruta), "extracted-results": dato})
                    for ruta, dato in zip(("/", "/entrar"), datos)]
        for lineas, esperados in ((resultados("info", ["1.24.0"], ["1.24.0"]), 1), (resultados("info", ["1.24.0"], ["1.25.0"]), 2),
                                  (resultados("info", [], []), 2), (resultados("medium", ["clave"], ["clave"]), 2)):
            with self.subTest(lineas):
                ctx.estado.hallazgos.clear()
                ctx.estado.trozos.clear()
                self.lanzar(ctx, lineas)
                self.assertEqual((len(ctx.estado.hallazgos), self.resumen.split()[0]), (esperados, str(esperados)))

    def test_dice_cuantas_peticiones_hizo(self):
        _, ctx = self.con_sitios()
        self.lanzar(ctx, hacer=f"echo '{json.dumps({'percent': '100', 'requests': '15480', 'total': '15480', 'rps': '50', 'errors': '0'})}' >&2")
        self.assertEqual(self.resumen, "0 resultados en 1 sitio, unas 15\u202f480 peticiones")

    def test_lo_encontrado_se_conserva_aunque_se_interrumpa(self):
        o, ctx = self.con_sitios()
        with mock.patch.object(ctx, "hallazgo", side_effect=lambda h: (ctx.estado.agregar(h), ctx.cancelado.set())), self.assertRaises(Cancelado):
            self.lanzar(ctx, [self.resultado(o)], hacer="sleep 30")
        self.assertEqual([h.titulo for h in ctx.estado.hallazgos.values()], ["Apache RCE"])

    def test_dice_por_donde_va(self):
        _, ctx = self.con_sitios()
        datos = json.dumps({"percent": "40", "requests": "4000", "total": "10000", "rps": "10", "errors": "12"})
        with mock.patch.object(ctx.consola, "avance") as avance:
            self.lanzar(ctx, hacer=f"echo '{datos}' >&2; echo suelto >&2")
        self.assertEqual([c.args for c in avance.call_args_list], [("nuclei: el resto", 4000, 10000, "faltan unos 10 min")])

    def test_confiesa_si_casi_nadie_le_contesto(self):
        for errores, avisa in (("900", True), ("30", False)):
            with self.subTest(errores):
                _, ctx = self.con_sitios()
                datos = json.dumps({"percent": "100", "requests": "2000", "total": "2000", "rps": "10", "errors": errores})
                self.lanzar(ctx, hacer=f"echo '{datos}' >&2")
                self.assertEqual(any("900 de 2000" in n for n in ctx.estado.notas), avisa)

    def test_si_falla_dice_por_que(self):
        _, ctx = self.con_sitios()
        with self.assertRaisesRegex(RuntimeError, "no pudo empezar"):
            self.lanzar(ctx, hacer="echo '{\"percent\":\"0\"}' >&2; echo '[FTL] no pudo empezar' >&2; exit 1")

    def test_sin_nuclei_lo_confiesa(self):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o)
        with self.assertRaises(Omitida):
            nuclei.ejecutar(ctx)
        self.assertTrue(any("nuclei" in n for n in ctx.estado.notas))

    def test_distingue_no_tenerlo_de_no_querer_usarlo(self):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        for externas, motivo in ((True, "no está instalado"), (False, "sin herramientas externas")):
            ctx = contexto(self, o, externas=externas)
            with mock.patch.object(nuclei.externas, "instalada", return_value=""), self.assertRaisesRegex(Omitida, motivo):
                nuclei.ejecutar(ctx)
            self.assertIn(motivo, ctx.estado.notas[0])


if __name__ == "__main__":
    unittest.main()
