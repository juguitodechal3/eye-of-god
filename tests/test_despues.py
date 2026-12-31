"""Lo que se hace con un escaneo ya terminado: marcar, comparar y reportar."""

import ast
import html
import json
import re
import stat
import unittest
from pathlib import Path

from ojodedios import comparacion, escaneo, informe, marcas
from ojodedios.analisis import ficheros, js
from ojodedios.fases import servicios, windows
from ojodedios.firmas import exposiciones
from ojodedios.informe.ingles import INGLES, prueba_en_ingles, titulo_en_ingles
from ojodedios.informe.reporte import reporte
from ojodedios.modelo import TU_SERVIDOR, Estado, Hallazgo, orden_curl, para_abrir, para_subir, pasos
from ojodedios.red import _PROBLEMAS_CERTIFICADO
from ojodedios.sesion import LA_TUYA
from tests.laboratorio import carpeta_temporal
from tests.test_cli import ojo
from tests.test_informe import HOSTIL
from tests.test_informe import estado as relleno

SITIO = "https://a.acme.com"


def fallo(tipo="inyeccion-sql", ruta="/x?id=1", parametro="id", severidad="alta", **datos):
    datos = {"evidencia": "con una comilla", "reproducir": f"curl -sk {SITIO}{ruta}", "fase": "vulns", **datos}
    return Hallazgo(tipo, f"Fallo {tipo}", severidad, datos.pop("confianza", "confirmada"), datos.pop("activo", SITIO), url=SITIO + ruta, parametro=parametro, **datos)


def hecho(*hallazgos, inicio="2026-12-01T10:00:00+01:00", fases=("dns", "puertos", "web", "rastreo", "vulns"), fin=True, **opciones):
    e = Estado("Acme", inicio=inicio, fin=inicio if fin else "", opciones={"modo": "normal", **opciones})
    e.fases = {f: {"titulo": f, "estado": "hecha", "resumen": "", "segundos": 1} for f in fases}
    ficha = next(iter(relleno().webs.values()))
    e.webs = {SITIO: ficha | {"host": "a.acme.com", "inicio": f"{SITIO}/", "ip": "203.0.113.7"}}
    e.subdominios = {"a.acme.com": {"fuentes": ["x"], "ips": ["203.0.113.7"], "cname": [], "comodin": False}}
    e.ips = {"203.0.113.7": next(iter(relleno().ips.values())) | {"nombres": [], "puertos": {"443": {"servicio": "https", "producto": "", "version": "", "saludo": ""}}}}
    e.urls = {f"{SITIO}/x?id=1": ["enlace"], f"{SITIO}/y?id=1": ["enlace"]}
    for h in hallazgos:
        e.agregar(h)
    return e


class ConCarpeta(unittest.TestCase):
    def setUp(self):
        self.programa = carpeta_temporal(self) / "acme"

    def guardar(self, estado, nombre="2026-12-01_100000"):
        carpeta = self.programa / nombre
        carpeta.mkdir(parents=True)
        (carpeta / "alcance.txt").write_text("@autorizacion: sí\na.acme.com\n")
        estado.guardar(carpeta / "estado.json")
        informe.escribir(estado, carpeta)
        return carpeta


class Marcas(ConCarpeta):
    def test_vale_para_todos_los_escaneos_del_programa_y_es_privado(self):
        h = fallo()
        una, otra = self.guardar(hecho(h)), self.guardar(hecho(h), "2026-12-02_100000")
        marcas.poner(una, h.id, "reportado", "enviado el lunes")
        self.assertEqual([(m.estado, m.nota) for m in marcas.leer(otra).values()], [("reportado", "enviado el lunes")])
        self.assertEqual(stat.S_IMODE((self.programa / "marcas.json").stat().st_mode), 0o600)
        marcas.poner(otra, h.id, "", "")
        self.assertEqual(marcas.leer(una), {})

    def test_un_falso_no_cuenta_y_queda_al_final(self):
        malo, bueno = fallo(ruta="/x?id=1"), fallo(ruta="/y?id=1")
        carpeta = self.guardar(hecho(malo, bueno))
        codigo, salida, _ = ojo("marcar", carpeta, malo.corto, "falso", "--nota", "es un señuelo")
        self.assertEqual(codigo, 0, salida)
        pagina, texto = (carpeta / "informe.html").read_text(), (carpeta / "informe.md").read_text()
        self.assertIn("Descartados por ti", pagina)
        self.assertIn("es un señuelo", pagina)
        self.assertLess(pagina.index("/y?id=1"), pagina.index("Descartados por ti"))
        self.assertIn("| Alta | 1 |", texto)
        self.assertEqual(len(Estado.cargar(carpeta / "estado.json").hallazgos), 2)  # el escaneo no se toca

    def test_un_reportado_sigue_contando_y_se_ve(self):
        carpeta = self.guardar(hecho(h := fallo()))
        ojo("marcar", carpeta, h.corto, "reportado", "--nota", "<b>H1-77</b>")
        pagina = (carpeta / "informe.html").read_text()
        self.assertIn("Reportado", pagina)
        self.assertIn("&lt;b&gt;H1-77", pagina)
        self.assertIn(h.corto, pagina)

    def test_ver_y_quitar(self):
        carpeta = self.guardar(hecho(h := fallo()))
        self.assertIn("Nada marcado", ojo("marcar", carpeta)[1])
        ojo("marcar", carpeta, h.corto[:4], "falso")
        self.assertRegex(ojo("marcar", carpeta)[1], rf"{h.corto}.*falso")
        ojo("marcar", carpeta, h.corto, "nada")
        self.assertIn("Nada marcado", ojo("marcar", carpeta)[1])

    def test_numeros_que_no_valen(self):
        carpeta = self.guardar(hecho(fallo()))
        for numero in ("zzzzzz", "000000", "../../x"):
            codigo, _, errores = ojo("marcar", carpeta, numero, "falso")
            self.assertEqual((codigo, "no hay ningún fallo" in errores), (2, True), numero)

    def test_un_fichero_roto_se_aparta_sin_perderlo(self):
        carpeta = self.guardar(hecho(h := fallo()))
        for roto in ("{", "[1]", '{"x": 3}', '{"x": {"estado": "raro"}}'):
            (self.programa / "marcas.json").write_text(roto)
            self.assertEqual(marcas.leer(carpeta), {}, roto)
        (self.programa / "marcas.json").write_text("{")
        marcas.poner(carpeta, h.id, "falso")
        self.assertEqual((self.programa / "marcas.json.roto").read_text(), "{")
        self.assertEqual(len(marcas.leer(carpeta)), 1)


class Comparar(ConCarpeta):
    def de(self, antes, despues):
        return comparacion.comparar(antes, despues)

    def test_lo_nuevo_lo_que_ya_no_esta_y_lo_que_sigue(self):
        viejo, igual, nuevo = fallo(ruta="/x?id=1"), fallo(ruta="/y?id=1"), fallo("cors", "/", "")
        c = self.de(hecho(viejo, igual), hecho(igual, nuevo))
        self.assertEqual(([h.id for h in c.nuevos], [h.id for h in c.idos], [h.id for h in c.siguen], c.sin_mirar), ([nuevo.id], [viejo.id], [igual.id], []))

    def test_no_dice_que_se_arreglo_lo_que_no_ha_vuelto_a_mirar(self):
        h = fallo()
        sin_sitio, sin_direccion = hecho(), hecho()
        sin_sitio.webs.clear()
        sin_direccion.urls.clear()
        for porque, despues in (("se cortó", hecho(fin=False)), ("sin esa fase", hecho(fases=("dns", "web"))), ("el sitio no contestó", sin_sitio), ("no pasó por esa dirección", sin_direccion)):
            with self.subTest(porque):
                c = self.de(hecho(h), despues)
                self.assertEqual((c.idos, [x.id for x in c.sin_mirar]), ([], [h.id]))

    def test_lo_prohibido_y_las_llamadas_tambien_dependen_de_por_donde_se_pase(self):
        fases = ("dns", "web", "rastreo", "contenido", "puertas", "llamadas")
        for fase in ("puertas", "llamadas"):
            h = fallo(ruta="/interno")
            h.fase = fase
            sin_pasar, prohibida, en_rutas = (hecho(fases=fases) for _ in range(3))
            for e in (sin_pasar, prohibida, en_rutas):
                e.urls.clear()
            prohibida.webs[h.activo]["cerradas"] = [h.url]
            en_rutas.rutas.append({"url": h.url, "estado": 200})
            idos = [[x.id for x in self.de(hecho(h, fases=fases), e).idos] for e in (sin_pasar, prohibida, en_rutas)]
            self.assertEqual(idos, [[], [h.id], [h.id]], fase)

    def test_tampoco_si_antes_se_miro_mas_a_fondo(self):
        h = fallo()
        for antes, despues in (({"modo": "profundo"}, {}), ({"formularios": True}, {})):
            self.assertEqual(self.de(hecho(h, **antes), hecho(**despues)).idos, [])

    def test_puertos_nombres_y_sitios(self):
        antes, despues = hecho(), hecho()
        antes.ips["203.0.113.7"]["puertos"]["22"] = {"servicio": "ssh"}
        despues.ips["203.0.113.7"]["puertos"]["8080"] = {"servicio": "http"}
        despues.subdominios["b.acme.com"] = dict(despues.subdominios["a.acme.com"])
        c = self.de(antes, despues)
        self.assertEqual((c.puertos_nuevos, c.puertos_idos, c.nombres_nuevos), (["203.0.113.7:8080"], ["203.0.113.7:22"], ["b.acme.com"]))

    def test_en_la_terminal_manda_la_fecha(self):
        viejo, nuevo = fallo(ruta="/x?id=1"), fallo(ruta="/y?id=1")
        una = self.guardar(hecho(viejo))
        otra = self.guardar(hecho(nuevo, inicio="2026-12-05T10:00:00+01:00"), "2026-12-05_100000")
        salidas = {ojo("comparar", *pedido)[1] for pedido in ((una, otra), (otra, una), (otra,))}
        self.assertEqual(len(salidas), 1)
        self.assertRegex(salidas.pop(), r"(?s)Nuevo.*/y.*Ya no está.*/x")
        codigo, _, errores = ojo("comparar", una)
        self.assertEqual((codigo, "anterior" in errores), (2, True))

    def test_las_capturas_tambien_mandan_por_la_fecha(self):
        una = self.guardar(hecho())
        otra = self.guardar(hecho(inicio="2026-12-05T10:00:00+01:00"), "2026-12-05_100000")
        for carpeta, foto in ((una, "vieja.png"), (otra, "nueva.png")):
            (carpeta / "fotos").mkdir()
            (carpeta / "fotos" / foto).write_bytes(b"x")
        for pedido in ((una, otra), (otra, una)):
            with self.subTest(pedido):
                salida = ojo("comparar", *pedido)[1]
                self.assertRegex(salida, r"Capturas nuevas: nueva\.png\nCapturas quitadas: vieja\.png")
                self.assertNotIn("Todo sigue igual", salida)


class Reporte(ConCarpeta):
    def test_en_los_dos_idiomas_con_lo_necesario(self):
        h = fallo(descripcion="Lo que se manda acaba en la consulta.", remedio="Usa consultas parametrizadas.", referencias=["https://ref.test/a"])
        for ingles, partes in ((False, ("Gravedad", "Cómo repetirlo", "Qué puede hacer", "Cómo se arregla")), (True, ("Severity", "Steps to reproduce", "Impact", "Remediation", "Tool output (Spanish)"))):
            texto = reporte(h, hecho(h), ingles)
            for parte in (*partes, "CVSS:3.1/", f"curl -sk {SITIO}/x?id=1", "https://ref.test/a", "CWE-89"):
                self.assertIn(parte, texto)

    def test_el_resumen_dice_que_y_donde_y_el_impacto_por_que_importa(self):
        h = fallo(descripcion="Quien lo use puede leer la base de datos entera.")
        for ingles, resumen, impacto in ((False, "Resumen", "Qué puede hacer un atacante"), (True, "Summary", "Impact")):
            with self.subTest(ingles=ingles):
                partes = dict(p.split("\n\n", 1) for p in reporte(h, hecho(h), ingles).split("## ")[1:])
                self.assertIn("a.acme.com/x", partes[resumen])
                self.assertIn("id", partes[resumen])
                self.assertNotEqual(partes[resumen].strip(), partes[impacto].strip())
                self.assertNotIn(partes[impacto].strip(), partes[resumen])
        self.assertIn("base de datos entera", reporte(h, hecho(h)).split("Qué puede hacer un atacante")[1])

    def test_todos_los_tipos_estan_en_ingles(self):
        tipos = {e.tipo for v in vars(exposiciones).values() if isinstance(v, (list, tuple)) for e in v if isinstance(e, exposiciones.Exposicion)}
        for ruta in (Path(escaneo.__file__).parent).rglob("*.py"):
            for n in ast.walk(ast.parse(ruta.read_text())):
                if isinstance(n, ast.Call) and getattr(n.func, "id", getattr(n.func, "attr", "")) in ("Hallazgo", "_hallazgo", "hallazgo") and n.args and isinstance(n.args[0], ast.Constant):
                    tipos.add(n.args[0].value)
        from ojodedios.fases.ciegas import FICHAS
        self.assertGreater(len(tipos), 50)
        self.assertEqual((tipos | set(FICHAS)) - set(INGLES), set())

    def test_la_prueba_tambien_sale_en_ingles(self):
        """Quien lo recibe no tiene por qué saber español. Lo que puso el objetivo se queda como estaba."""
        eco = "…<p>Hola y adiós con «comillas», {} ojo1'\"<x>…"
        for es, en in (
            (f"se refleja sin escapar en el HTML: {eco}, pero hay una Content-Security-Policy que puede frenarlo; en un navegador de verdad se ejecutó",
             f"reflected unescaped in the HTML: {eco}, but there is a Content-Security-Policy that may stop it; it ran in a real browser"),
            ("con una condición verdadera (rayo' AND '1'<'2) la página no cambia; con la falsa (rayo' AND '2'<'1) es otra. Repetido 4 veces con números distintos",
             "a true condition (rayo' AND '1'<'2) leaves the page unchanged; a false one (rayo' AND '2'<'1) changes it. Repeated 4 times with different numbers"),
            ("la página tarda justo lo que se le pide (MySQL): 5 s, 0 s, 2 s", "the response takes exactly as long as requested (MySQL): 5 s, 0 s, 2 s"),
            ("la respuesta trae 12 correos, 1 documento de identidad y 2 contraseñas o sus resúmenes. Aquí no se guarda ninguno", "the response includes 12 email addresses, 1 identity document and 2 passwords or their hashes. None of them was stored"),
            ("le falta HttpOnly y SameSite: la puede leer cualquier script de la página; otras webs pueden hacer que se mande", "it lacks HttpOnly and SameSite: any script on the page can read it; other sites can cause it to be sent"),
            ("sin firma y diciendo que no la lleva («alg»: «none»), la página de la cuenta A se sigue abriendo; sin el token, no", "with no signature and “alg” set to “none”, the page of account A still opens; without the token, it does not"),
            ("/admin contesta 403; con la cabecera X-Original-URL, 200 y 1 byte («Panel y más»). Con lo mismo se abren /a, /b", "/admin returns 403; with the X-Original-URL header, 200 and 1 byte (“Panel y más”). The same trick also opens /a, /b"),
            ("el sitio solo se la enseña a la cuenta A, y con la cuenta B se abre igual; sin entrar contesta mandando a otra página, y con una dirección inventada no sale",
             "the site only links it for account A, yet account B opens it too; without logging in it redirects elsewhere, and a made-up address does not return it"),
            ("CVE-1 (7.5, explotada en ataques reales): X; or y; CVE-2 (8, con exploit publicado, 94 % de probabilidad de ataque en 30 días): Z … y 3 más; visto en https://a.acme.com, https://b.acme.com y 2 sitios más como «9.6p1 y algo»",
             "CVE-1 (7.5, exploited in real attacks): X; or y; CVE-2 (8, public exploit available, 94% chance of attack within 30 days): Z … and 3 more; seen at https://a.acme.com, https://b.acme.com and 2 more sites as “9.6p1 y algo”"),
            ("copias: lectura y escritura (Copias de la web)\nSYSVOL: lectura", "copias: read and write (Copias de la web)\nSYSVOL: read"),
            ("smb://10.0.0.1/a.kdbx (caja de contraseñas)\ny 4 más", "smb://10.0.0.1/a.kdbx (password vault)\nand 4 more"),
            ("ftp://10.0.0.1/web.config: <add value=\"••••\" />\nCompletas en secretos.jsonl", "ftp://10.0.0.1/web.config: <add value=\"••••\" />\nMasked here: the tester has the full values"),
            ("10.0.0.1:3389 abierto Microsoft Terminal Services", "10.0.0.1:3389 open Microsoft Terminal Services"),
            ("500/udp contesta modo agresivo, se presenta como ike@acme.com. Identidad: ike@acme.com", "500/udp answers in aggressive mode and identifies itself as ike@acme.com. Identity: ike@acme.com"),
        ):
            with self.subTest(es=es):
                self.assertEqual(prueba_en_ingles(es), en)
                texto = reporte(fallo(evidencia=es), hecho(), True)
                self.assertIn(en, texto)
                self.assertNotIn("Spanish", texto)

    def test_lo_que_no_es_nuestro_no_se_traduce_ni_se_da_por_traducido(self):
        for texto in ("PHP Version 8.1.2", "", "Hola y adiós", "la página de cualquiera", "con una comilla: «a medio corta…", "Hola\nla página de cualquiera"):
            self.assertIsNone(prueba_en_ingles(texto))
        self.assertEqual(prueba_en_ingles("se refleja sin escapar en el HTML: el contenido y 2 correos"), "reflected unescaped in the HTML: el contenido y 2 correos")

    def test_el_titulo_en_ingles_no_pierde_el_detalle(self):
        for tipo, es, en in (
            ("secreto-expuesto", "Secreto en contenido público: clave secreta de Stripe", "Secret exposed in public content: Stripe secret key"),
            ("certificado", "Certificado con problemas: autofirmado", "TLS certificate problem: self-signed"),
            ("servicio-sin-autenticar", "MySQL deja entrar sin contraseña", "Service without authentication: MySQL"),
            ("servicio-sin-autenticar", "redis atiende sin autenticación", "Service without authentication: redis"),
            ("servicio-expuesto", "Servicio sensible accesible desde internet: ldap", "Sensitive service reachable from the network: ldap"),
            ("version-vulnerable", "OpenSSH 9.6p1, paquete de Ubuntu: 1 CVE conocido", "Outdated software with known vulnerabilities: OpenSSH 9.6p1"),
            ("xss-reflejado", "Posible XSS reflejado", "Reflected cross-site scripting (XSS)"),
        ):
            with self.subTest(es):
                h = fallo(tipo)
                h.titulo, h.parametro = es, "OpenSSH 9.6p1" if tipo == "version-vulnerable" else ""
                texto = reporte(h, hecho(h), True)
                self.assertEqual(texto.splitlines()[0], f"# {en}")
                self.assertNotIn(es, texto)

    def test_cada_nombre_que_puede_salir_esta_en_ingles(self):
        """Si mañana se añade un tipo de clave o un motivo nuevo, aquí se nota."""
        motivos = [*ficheros._NOMBRES, *ficheros._FINALES, ficheros.sospecha("claves.txt"), ficheros.sospecha("backup.zip")]
        for texto in (*(f"smb://a/b ({m})" for m in motivos), *(f"copias: {p}" for p in windows._PERMISOS.values()), *(f"copias: {p} (Nota)" for p in windows._PERMISOS.values()), *(f"{t}: -u root" for t in servicios._ARBOLES)):
            with self.subTest(texto):
                self.assertIsNotNone(prueba_en_ingles(texto))
        for tipo, delante, detalles in (("secreto-expuesto", "Secreto en contenido público", [p[0] for p in js._PATRONES]), ("certificado", "Certificado con problemas", [*_PROBLEMAS_CERTIFICADO.values(), "caduca en menos de 14 días"])):
            for detalle in detalles:
                with self.subTest(detalle):
                    h = fallo(tipo)
                    h.titulo = f"{delante}: {detalle}"
                    self.assertTrue(detalle == "JWT" or detalle not in titulo_en_ingles(h))

    def test_lo_que_no_esta_en_la_tabla_tambien_sale(self):
        self.assertIn("nuclei:cosa", reporte(fallo("nuclei:cosa"), hecho(), True))

    def test_avisa_si_no_esta_confirmado(self):
        for ingles, aviso in ((False, "antes de mandarlo"), (True, "Verify manually")):
            self.assertIn(aviso, reporte(fallo(confianza="revisar"), hecho(), ingles))
            self.assertNotIn(aviso, reporte(fallo(), hecho(), ingles))

    def test_tapa_cookies_y_autorizaciones_de_la_orden(self):
        h = fallo(reproducir="curl -sk -H 'Cookie: sid=8f2c9a7b6d5e4f3a' -H 'Authorization: Bearer abcdef0123456789' -H 'X-Api-Key: zz99887766554433' https://a.acme.com/x")
        texto = reporte(h, hecho(h), True)
        for secreto in ("8f2c9a7b6d5e4f3a", "abcdef0123456789", "zz99887766554433"):
            self.assertNotIn(secreto, texto)
        self.assertIn("sid=", texto)

    def pasos(self, h, ingles=False):
        return reporte(h, hecho(h), ingles).split("Steps to reproduce" if ingles else "Cómo repetirlo")[1].split("\n## ")[0]

    def test_la_cookie_que_se_ataca_sale_entera(self):
        """Sin ella el reporte no sirve: es la propia prueba."""
        orden = orden_curl(SITIO + "/x", cabeceras={"Cookie": "sid=1' AND SLEEP(5)-- -; otra=8f2c9a7b6d5e4f3a"})
        self.assertIn("SLEEP(5)-- -;", self.pasos(fallo(parametro="Cookie sid", reproducir=orden)))
        self.assertNotIn("8f2c9a7b6d5e4f3a", self.pasos(fallo(parametro="Cookie sid", reproducir=orden)))
        self.assertNotIn("SLEEP(5)-- -;", self.pasos(fallo(parametro="Cookie otra", reproducir=orden)))

    def test_varias_ordenes_salen_enteras_y_cada_una_en_su_renglon(self):
        primera, segunda = orden_curl(SITIO + "/x?a=1;b", cabeceras={"Cookie": "sid=8f2c9a7b6d5e4f3a"}), orden_curl(SITIO + "/y")
        renglones = self.pasos(fallo(reproducir=f"{primera}; {segunda}")).splitlines()
        self.assertIn(segunda, renglones)
        self.assertEqual([r.rsplit(" ", 1)[1] for r in renglones if r.startswith("curl")], [f"'{SITIO}/x?a=1;b'", f"{SITIO}/y"])
        self.assertIn("Ejecuta estas órdenes", "".join(renglones))

    def test_lo_que_se_ve_en_el_navegador_va_paso_a_paso(self):
        url = SITIO + "/#%3Cimg%20src=x%3E"
        for ingles, abre, consola in ((False, "1. Abre esta dirección en un navegador:", "2. Escribe esto en la consola"), (True, "1. Open this address in a browser:", "2. Type this in the browser console")):
            simple, con_consola = self.pasos(fallo("xss-dom", reproducir=para_abrir(url)), ingles), self.pasos(fallo("prototipo-contaminable", reproducir=para_abrir(url, "Object.keys(Object.prototype)")), ingles)
            for texto in (simple, con_consola):
                self.assertIn(f"{abre}\n\n```\n{url}\n```", texto)
                self.assertNotIn("```sh", texto)
            self.assertIn(consola, con_consola)
            self.assertIn("\nObject.keys(Object.prototype)\n```\n\n3. ", con_consola)

    def test_tapa_tambien_lo_de_las_ordenes_con_varios_renglones(self):
        orden = orden_curl(SITIO + "/x", "POST", {"Cookie": "sid=8f2c9a7b6d5e4f3a"}, "<?xml version='1.0'?>\n<a>1; 2</a>")
        texto = self.pasos(fallo(reproducir=f"{orden}; {orden}"))
        self.assertNotIn("8f2c9a7b6d5e4f3a", texto)
        self.assertEqual(texto.count("\n<a>1; 2</a>' "), 2)

    def test_un_fichero_que_se_sube_tambien_va_paso_a_paso(self):
        """Y con su contenido tal cual, para copiarlo sin que se cuele nada."""
        h = fallo("subida-sin-control", reproducir=para_subir(SITIO + "/perfil", "ojo1a.php", "GIF89a<?php\n echo 6*7;'", orden_curl(SITIO + "/fotos/ojo1a.php")))
        for ingles, partes in ((False, ("1. Abre esta dirección", "2. Sube ahí un fichero llamado `ojo1a.php`", "3. Ejecuta esta orden")), (True, ("1. Open this address", "2. Upload a file named `ojo1a.php`", "3. Run this command"))):
            with self.subTest(ingles=ingles):
                texto = self.pasos(h, ingles)
                for parte in (*partes, f"\n{SITIO}/perfil\n", "```\nGIF89a<?php\n echo 6*7;'\n```", f"```sh\n{orden_curl(SITIO + '/fotos/ojo1a.php')}\n```"):
                    self.assertIn(parte, texto)

    def test_en_el_informe_tambien_se_leen_por_pasos(self):
        varios = fallo("cache-envenenable", reproducir=f"{orden_curl(SITIO + '/a?x=1;2')}; {orden_curl(SITIO + '/a')}")
        visto = fallo("prototipo-contaminable", "/b", reproducir=para_abrir(SITIO + "/#x'y", "Object.keys(Object.prototype)"))
        subido = fallo("subida-sin-control", "/c", reproducir=para_subir(SITIO + "/perfil", "a.php", "GIF89a<?php\n echo 6*7;'", orden_curl(SITIO + "/fotos/a.php")))
        e = hecho(varios, visto, subido)
        for texto in (informe.pagina(e, Path("/x")), informe.markdown(e)):
            texto = html.unescape(re.sub(r"<[^<>]*>", "\n", texto))
            for renglon in (orden_curl(SITIO + "/a?x=1;2"), orden_curl(SITIO + "/a"), SITIO + "/#x'y", "Object.keys(Object.prototype)", "GIF89a<?php", " echo 6*7;'", "Ejecuta esta orden en una terminal:"):
                self.assertIn(renglon, texto.splitlines())
            self.assertIn("Abre esta dirección en un navegador:", texto)

    def test_una_orden_a_medias_o_rara_no_se_parte(self):
        """Las hay que escribe nuclei, con sus propias comillas, y las que se cortaron por largas."""
        for orden in ("curl -d 'it'\\''s; x' https://a.acme.com/", "curl -d 'a; b", 'curl -H "X: \\"a; b\\"" https://a.acme.com/', "curl -d 'uno\ndos' https://a.acme.com/"):
            with self.subTest(orden=orden):
                self.assertEqual(pasos(orden), [("orden", orden, "")])

    def test_dice_que_hay_que_poner_en_cada_hueco(self):
        h = fallo(reproducir=f"curl -sk -H 'Cookie: sid={LA_TUYA}' '{SITIO}/x?u=http%3A%2F%2F{TU_SERVIDOR}%2F'")
        for trozo in (f"sid={LA_TUYA}", "la sesión de una cuenta tuya", "un servidor tuyo"):
            self.assertIn(trozo, self.pasos(h))
        for trozo in ("sid=YOUR_SESSION", "YOUR-SERVER", "a session of your own"):
            self.assertIn(trozo, self.pasos(h, True))
        self.assertNotRegex(reporte(h, hecho(h), True), f"{LA_TUYA}|{TU_SERVIDOR}")

    def test_un_objetivo_hostil_no_se_sale_de_su_sitio(self):
        h = fallo(ruta=f"/a?id=1{HOSTIL}", evidencia=f"```\n# Título falso\n[pincha](https://malo.test){HOSTIL}", reproducir="curl 'https://a.acme.com/```\n# otro'")
        for ingles in (False, True):
            fuera = re.sub(r"(?ms)^(`{3,})\w*\n.*?^\1$", "", reporte(h, hecho(h), ingles))
            fuera = re.sub(r"(?<!`)(`+)(?!`).+?(?<!`)\1(?!`)", "", fuera)
            self.assertNotRegex(fuera, r"(?m)^# (?:Título falso|otro)|\]\(https://malo|(?<!\\)<(?:script|img)")

    def test_por_la_terminal_sin_colores(self):
        carpeta = self.guardar(hecho(h := fallo()))
        codigo, salida, _ = ojo("reporte", carpeta, h.corto, "--ingles")
        self.assertEqual((codigo, salida.startswith("# "), "\x1b" in salida), (0, True, False))
