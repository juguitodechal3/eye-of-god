import html
import random
import re
import shlex
import sqlite3
import time
import types
import unittest
import urllib.request
from unittest import mock
from urllib.parse import unquote, urlsplit

from ojodedios.analisis.comparar import Pagina, comun
from ojodedios.examen.web import Tienda
from ojodedios.fases import ciegas
from ojodedios.alcance import Alcance
from ojodedios.red import Cliente, Respuesta
from tests.laboratorio import ServidorDNS, ServidorHTTP
from tests.objetivo import contexto

HTML = ("Content-Type", "text/html; charset=utf-8")


def respuesta(cuerpo, estado=200, **cabeceras):
    return Respuesta("GET", "http://a.test/", estado, [HTML, *cabeceras.items()], cuerpo.encode())


class Comparar(unittest.TestCase):
    def igual(self, a, b, sin=""):
        return Pagina.de(respuesta(a), sin) == Pagina.de(respuesta(b), sin)

    def test_no_cuentan_los_numeros_ni_lo_que_no_se_ve(self):
        self.assertTrue(self.igual("<p>Lanza</p><small>Visita 123</small><input value=a81f>", "<p>Lanza</p><small>Visita 9</small><input value=77bc>"))
        self.assertTrue(self.igual("<p>Lanza</p><script>var x='uno'</script>", "<p>Lanza</p><script>var x='dos'</script>"))
        self.assertFalse(self.igual("<p>Lanza</p>", "<p>No hay nada</p>"))
        self.assertFalse(self.igual("<li>Lanza<li>Lanza", "<li>Lanza"))  # también importa cuántas veces

    def test_no_cuenta_lo_que_se_ha_mandado(self):
        self.assertTrue(self.igual("Resultados de lanza: nada", "Resultados de lanza AND 1&lt;2: nada", "lanza AND 1<2"))

    def test_tambien_el_estado_y_adonde_manda(self):
        self.assertNotEqual(Pagina.de(respuesta("x")), Pagina.de(respuesta("x", 500)))
        self.assertNotEqual(Pagina.de(respuesta("", 302, Location="/a")), Pagina.de(respuesta("", 302, Location="/b")))

    def test_lo_que_cambia_solo_no_se_mira(self):
        veces = [Pagina.de(respuesta(f"<p>Lanza</p><p>{x}</p>")) for x in ("Oferta", "Novedad", "Oferta")]
        base, baila = comun(veces)
        self.assertEqual(Pagina.de(respuesta("<p>Lanza</p><p>Novedad</p>")).sin(baila), base)
        self.assertNotEqual(Pagina.de(respuesta("<p>Nada</p><p>Novedad</p>")).sin(baila), base)


class ConWeb(unittest.TestCase):
    def setUp(self):
        for nombre, valor in (("ESPERA", 0.4), ("HILOS", 12)):
            rapido = mock.patch.object(ciegas, nombre, valor)
            rapido.start()
            self.addCleanup(rapido.stop)

    def mirar(self, puerto, *rutas, **opciones):
        with ServidorDNS([("ojo.test", "A", "127.0.0.1")]) as dns:
            ctx = contexto(self, types.SimpleNamespace(dns=dns), alcance=f"127.0.0.1:{puerto}", **opciones)
            base = f"http://127.0.0.1:{puerto}"
            ctx.estado.webs[base] = {"host": "127.0.0.1", "puerto": puerto, "esquema": "http", "inicio": f"{base}/", "estado": 200, "redirige": "", "igual_que": "", "titulo": "", "tecnologias": {}}
            ctx.estado.urls = {base + r: ["enlace"] for r in rutas}
            self.ctx, self.resumen = ctx, ciegas.ejecutar(ctx)
        self.hallados = {(h.tipo, urlsplit(h.url).path, h.parametro): h for h in ctx.estado.hallazgos.values()}
        return self.hallados


class Tiempos(unittest.TestCase):
    def test_en_la_vida_real_son_segundos_enteros(self):
        """Hay bases y programas que no admiten medio segundo, o que lo redondean por su cuenta."""
        self.assertEqual([ciegas.segundos(n) for n in (3.4, 1.8, 0.6 * 3, 1.5 * 3, 0, 0.24)], [3, 2, 2, 5, 0, 0.24])

    def test_nada_tarda_mas_de_lo_que_espera_el_cliente(self):
        self.assertLess(ciegas.segundos(max(ciegas._COMPAS) * ciegas.MAXIMA) + ciegas.MAXIMA / ciegas.HOLGURA, Cliente(Alcance.de_texto("127.0.0.1"), None).tiempo)


class LaTienda(ConWeb):
    """La web del examen: páginas con el fallo y, a su lado, otras sanas que se les parecen."""

    @classmethod
    def setUpClass(cls):
        cls.tienda = cls.enterClassContext(Tienda())

    def test_sql_que_solo_cambia_la_pagina(self):
        h = self.mirar(self.tienda.puerto, "/producto?id=1")[("inyeccion-sql", "/producto", "id")]
        self.assertEqual((h.severidad, h.confianza), ("alta", "confirmada"))
        self.assertIn("verdadera", h.evidencia)
        verdadera, falsa = (urlsplit(shlex.split(o)[-1]) for o in h.reproducir.split("; "))
        self.assertEqual([b"Lanza" in urllib.request.urlopen(u.geturl()).read() for u in (verdadera, falsa)], [True, False])

    def test_sql_que_solo_cambia_el_tiempo(self):
        h = self.mirar(self.tienda.puerto, "/envio?zona=1")[("inyeccion-sql", "/envio", "zona")]
        self.assertIn("tarda", h.evidencia)
        self.assertIn("sleep", unquote(h.reproducir).lower())
        self.assertIn("time_total", h.reproducir)

    def test_ordenes_del_sistema(self):
        h = self.mirar(self.tienda.puerto, "/estado?equipo=127.0.0.1")[("inyeccion-de-ordenes", "/estado", "equipo")]
        self.assertEqual(h.severidad, "critica")

    def test_no_se_equivoca_con_las_sanas(self):
        self.assertEqual(self.mirar(self.tienda.puerto, "/sano/producto?id=1", "/sano/numero?id=1", "/sano/lento?pagina=1", "/sano/eco?ver=todo", "/sano/buscar?q=lanza", "/noticia?titulo=Rebajas"), {})



class SinPerderElTiempo(ConWeb):
    def test_lo_que_se_atasca_con_un_salto_de_linea_se_descarta_enseguida(self):
        """Quien copia el valor en una cabecera se rompe con el salto de línea, y el cliente espera para nada."""
        def web(p):
            if "\n" in p.args.get("lang", ""):
                time.sleep(1.2)
            return 200, [HTML], b"Hola"
        with ServidorHTTP(web) as s, mock.patch.object(ciegas, "_lleva_el_compas") as compas:
            self.assertEqual(self.mirar(s.puerto, "/idioma?lang=es"), {})
            compas.assert_not_called()
            self.assertEqual(sum("sleep" in unquote(p.objetivo) and "\n" in p.args.get("lang", "") for p in s.peticiones), 2)

    def test_si_ya_se_sabe_que_parte_las_cabeceras_ni_se_prueba(self):
        with ServidorHTTP(lambda p: (200, [HTML], b"Hola")) as s:
            base = f"http://127.0.0.1:{s.puerto}"
            with mock.patch.object(ciegas, "_sabidos", return_value={("inyeccion-de-cabeceras", "/idioma", "lang")}):
                self.mirar(s.puerto, "/idioma?lang=es")
            self.assertFalse([p for p in s.peticiones if "\n" in p.args.get("lang", "")], base)


class AMedida(ConWeb):
    def servir(self, atender):
        def en_octetos(p):
            estado, cabeceras, cuerpo = atender(p)
            return estado, cabeceras, cuerpo.encode()
        servidor = ServidorHTTP(en_octetos)
        self.addCleanup(servidor.cerrar)
        return servidor

    @staticmethod
    def consultar(consulta):
        base = sqlite3.connect(":memory:")
        try:
            base.create_function("sleep", 1, lambda s: time.sleep(float(s)) or 0)
            base.executescript("create table dioses(nombre text, de text); insert into dioses values ('Zeus','rayo'),('Hades','casco'),('Atenea','lanza');")
            return base.execute(consulta).fetchall()
        except sqlite3.Error:
            return []
        finally:
            base.close()

    def test_en_un_texto_entre_comillas_aunque_la_pagina_repita_lo_buscado(self):
        def atender(p):
            q = p.args.get("de", "")
            filas = self.consultar(f"select nombre from dioses where de like '%{q}%'")
            return 200, [HTML], f"<p>Has buscado {html.escape(q)}</p><p>{random.random()}</p><ul>{''.join(f'<li>{n}' for n, in filas) or 'Nadie'}</ul>"
        self.assertIn(("inyeccion-sql", "/dioses", "de"), self.mirar(self.servir(atender).puerto, "/dioses?de=rayo"))

    def test_si_la_orden_ensena_su_salida_esta_confirmada(self):
        def atender(p):
            q = p.args.get("host", "")
            m = re.search(r";.*expr (\d+) \+ (\d+)", q)
            return 200, [HTML], f"<pre>PING {html.escape(q.split(';')[0])}\n{int(m[1]) + int(m[2]) if m else ''}</pre>"
        h = self.mirar(self.servir(atender).puerto, "/ping?host=a")[("inyeccion-de-ordenes", "/ping", "host")]
        self.assertEqual(h.confianza, "confirmada")
        self.assertIn("suma", h.evidencia)

    def test_una_pagina_que_cambia_al_azar_no_es_un_fallo(self):
        servidor = self.servir(lambda p: (200, [HTML], f"<p>{random.choice(['Lanza', 'Escudo', 'Yelmo'])}</p><p>{random.choice(['Oferta', 'Nuevo'])}</p>"))
        self.assertEqual(self.mirar(servidor.puerto, *(f"/p{chr(97 + n)}?id=1" for n in range(12))), {})

    def test_un_buscador_que_parte_las_palabras_no_es_un_fallo(self):
        def atender(p):
            palabras = set(re.findall(r"\w+", p.args.get("q", "").lower()))
            vistos = [n for n in ("lanza", "casco", "3000", "9000", "and") if n in palabras]
            return 200, [HTML], f"<ul>{''.join(f'<li>{v}</li>' for v in vistos) or 'Nada'}</ul>"
        self.assertEqual(self.mirar(self.servir(atender).puerto, "/buscar?q=lanza"), {})

    def test_un_numero_que_va_dentro_de_la_ruta(self):
        def atender(p):
            numero = unquote(p.ruta).removeprefix("/dios/").removesuffix("/ficha")
            filas = self.consultar(f"select nombre from dioses where rowid = {numero}")
            return 200, [HTML], f"<h1>{filas[0][0] if filas else 'Nadie'}</h1>"
        h = self.mirar(self.servir(atender).puerto, "/dios/2/ficha")[("inyeccion-sql", "/dios/2/ficha", "/dios/{aquí}/ficha")]
        self.assertIn("/dios/2%20AND%20", h.reproducir)

    def test_una_cabecera_que_acaba_en_una_consulta(self):
        def atender(p):
            self.consultar(f"insert into dioses select 'x', '{p.cabeceras.get('User-Agent', '')}'")
            return 200, [HTML], "<p>Hola</p>"
        h = self.mirar(self.servir(atender).puerto)[("inyeccion-sql", "/", "User-Agent")]
        self.assertIn("User-Agent", h.reproducir)

    def test_una_cookie_que_acaba_en_una_consulta(self):
        def atender(p):
            m = re.search(r"seguimiento=([^;]*)", p.cabeceras.get("Cookie", ""))
            self.consultar(f"select 1 from dioses where nombre = '{unquote(m[1]) if m else ''}'")
            return 200, [HTML, ("Set-Cookie", "seguimiento=ab12; Path=/"), ("Set-Cookie", "sesion=x; Path=/")], "<p>Hola</p>"
        self.assertIn(("inyeccion-sql", "/", "Cookie seguimiento"), self.mirar(self.servir(atender).puerto))
        self.assertNotIn(("inyeccion-sql", "/", "Cookie sesion"), self.hallados)

    def test_una_cabecera_que_ensena_el_error(self):
        def atender(p):
            comillas = p.cabeceras.get("Referer", "").count("'")
            return 200, [HTML], "<p>You have an error in your SQL syntax</p>" if comillas % 2 else "<p>Hola</p>"
        h = self.mirar(self.servir(atender).puerto)[("inyeccion-sql", "/", "Referer")]
        self.assertIn("error", h.evidencia)

    def test_una_base_que_entiende_los_operadores_de_mongo(self):
        def atender(p):
            v = p.args.get("usuario") or p.args.get("usuario[$eq]")
            raro = any(k.startswith("usuario[") and k != "usuario[$eq]" for k in p.args)
            return 200, [HTML], "<p>Fallo interno</p>" if raro else "<p>Ficha de Zeus</p>" if v == "zeus" else "<p>Nadie</p>"
        h = self.mirar(self.servir(atender).puerto, "/ficha?usuario=zeus")[("inyeccion-nosql", "/ficha", "usuario")]
        self.assertIn("$eq", unquote(h.reproducir))
        bueno, otro = (unquote(shlex.split(o)[-1]).partition("=")[2] for o in h.reproducir.split("; "))
        self.assertEqual((bueno, otro == "zeus"), ("zeus", False))

    def test_php_convierte_en_uno_cualquier_lista_y_no_es_un_fallo(self):
        def atender(p):
            v = "1" if any(k.startswith("id[") for k in p.args) else p.args.get("id", "")
            return 200, [HTML], "<p>Lanza</p>" if v == "1" else "<p>Nada</p>"
        self.assertEqual(self.mirar(self.servir(atender).puerto, "/ver?id=1"), {})

    def test_una_calculadora_que_ejecuta_lo_que_le_llega(self):
        def atender(p):
            if m := re.search(r"__import__\('time'\)\.sleep\(([\d.]+)\)", p.args.get("expr", "")):
                time.sleep(float(m[1]))
            return 200, [HTML], "<p>Hecho</p>"
        h = self.mirar(self.servir(atender).puerto, "/calcular?expr=2")[("inyeccion-de-codigo", "/calcular", "expr")]
        self.assertEqual(h.severidad, "critica")
        self.assertIn("Python", h.evidencia)

    def test_si_la_web_es_tan_lenta_que_no_se_puede_medir_lo_dice(self):
        with mock.patch.object(ciegas, "MAXIMA", 0.4):
            servidor = self.servir(lambda p: (time.sleep(0.2), (200, [HTML], "<p>Hola</p>"))[1])
            self.mirar(servidor.puerto, "/a?id=1")
        self.assertIn("va muy lento", " ".join(self.ctx.estado.notas))

    def test_no_manda_nada_que_pueda_cambiar_datos(self):
        vistos = []
        servidor = self.servir(lambda p: (vistos.append(unquote(p.objetivo) + " " + unquote(str(dict(p.cabeceras)))), (200, [HTML], "<p>Hola</p>"))[1])
        self.mirar(servidor.puerto, "/a?id=1", "/b?nombre=ana")
        self.assertGreater(len(vistos), 20)
        for pedido in vistos:
            self.assertNotRegex(pedido, r"(?i)\bor\b|\b(?:delete|update|insert|drop|alter|create|rm|wget|curl)\b")

    def test_lo_que_ya_se_sabe_no_se_vuelve_a_probar_y_hay_un_tope(self):
        with mock.patch.dict(ciegas.PARAMETROS_POR_SITIO, normal=2):
            servidor = self.servir(lambda p: (200, [HTML], "<p>Hola</p>"))
            self.mirar(servidor.puerto, *(f"/p{chr(97 + n)}?id=1" for n in range(5)))
        self.assertIn("3 parámetros", " ".join(self.ctx.estado.notas))
