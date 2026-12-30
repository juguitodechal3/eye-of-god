"""Fallos que hacen que el servidor llame a otro sitio, y quien escucha si llama."""

import json
import re
import socket
import threading
import time
import unittest
import urllib.request
from unittest import mock
from urllib.parse import parse_qs, unquote, urlsplit

from ojodedios.examen import web as tienda
from ojodedios.fases import llamadas, nuclei, rastreo, web
from ojodedios.modelo import TU_SERVIDOR
from ojodedios.oyente import Oyente, eco
from tests import test_vulns
from tests.objetivo import TEXTO, con_sitio, contexto_de_web, pagina
from tests.test_cli import ojo

HOLA_LDAP = bytes.fromhex("300c020101600702010304008000")


def bajar(url, **cabeceras):
    """Como lo haría una aplicación: sin hacer caso de lo que vaya antes de la arroba."""
    partes = urlsplit(url)
    if partes.hostname != "127.0.0.1":
        return ""
    with urllib.request.urlopen(urllib.request.Request(f"http://{partes.hostname}:{partes.port}{partes.path}", headers=cabeceras), timeout=5) as r:
        return r.read().decode()


def buscar_por_ldap(ip, puerto, nombre):
    """Lo que hace Java con «${jndi:ldap://…}»: se presenta y pregunta por ese nombre."""
    with socket.create_connection((ip, int(puerto)), 5) as s:
        s.sendall(HOLA_LDAP)
        hola = s.recv(100)
        cuerpo = b"\x02\x01\x02\x63" + bytes([len(nombre) + 2]) + b"\x04" + bytes([len(nombre)]) + nombre.encode()
        s.sendall(b"\x30" + bytes([len(cuerpo)]) + cuerpo)
        return hola, s.recv(100)


class ElOyente(unittest.TestCase):
    def setUp(self):
        self.oyente = Oyente("127.0.0.1")
        self.addCleanup(self.oyente.cerrar)

    def test_apunta_quien_llama_y_con_que_sena(self):
        sena, otra = self.oyente.sena(), self.oyente.sena()
        self.assertEqual(bajar(self.oyente.url(sena), **{"User-Agent": "curl/8"}), eco(sena))
        llamada, = self.oyente.llamadas(sena)
        self.assertEqual((llamada.de, llamada.como, llamada.con), ("127.0.0.1", "HTTP", "curl/8"))
        self.assertEqual(self.oyente.llamadas(otra), [])

    def test_el_eco_no_lleva_la_sena_dentro(self):
        """Si no, una página que repita la dirección parecería que la ha abierto."""
        sena = self.oyente.sena()
        self.assertNotIn(sena, eco(sena))

    def test_a_un_navegador_le_da_un_guion_vacio(self):
        self.assertEqual(bajar(f"{self.oyente.url(self.oyente.sena())}.js"), "")

    def test_tambien_entiende_ldap(self):
        sena = self.oyente.sena()
        hola, adios = buscar_por_ldap("127.0.0.1", self.oyente.puerto, sena)
        self.assertEqual((hola[:7], adios[5]), (bytes.fromhex("300c0201016107"), 0x65))
        self.assertEqual([l.como for l in self.oyente.llamadas(sena)], ["LDAP"])

    def test_lo_que_no_conoce_no_se_apunta(self):
        bajar(self.oyente.url("ojo000000000000"))
        self.assertEqual(self.oyente.llamadas("ojo000000000000"), [])

    def test_quien_se_queda_callado_no_molesta_a_los_demas(self):
        with socket.create_connection(("127.0.0.1", self.oyente.puerto)):
            sena = self.oyente.sena()
            bajar(self.oyente.url(sena))
            self.assertTrue(self.oyente.llamadas(sena))

    def test_al_cerrar_deja_de_escuchar(self):
        self.oyente.cerrar()
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", self.oyente.puerto), 1)


class ConSitio(unittest.TestCase):
    def mirar(self, responder, enlace="/ver?url=http://fotos.acme.example/a.png", **opciones):
        def con_portada(p):
            return responder(p) or ((200, [TEXTO], pagina(f"<a href='{enlace}'>x</a>")) if p.ruta == "/" else (404, [TEXTO], pagina("No está")))
        self.enterContext(mock.patch.multiple(llamadas, ESPERA=0.3, ESPERA_DE_PERSONAS=1.5))
        self.ctx, self.sitio = con_sitio(self, con_portada, web, rastreo, llamadas, **opciones)
        self.ctx.acabar()
        return [h for h in self.ctx.estado.hallazgos.values() if h.fase == "llamadas"]

    def tipos(self, *mas, **opciones):
        return [h.tipo for h in self.mirar(*mas, **opciones)]


class Visita(ConSitio):
    def test_el_servidor_abre_la_direccion_que_le_dan(self):
        def responder(p):
            if p.ruta == "/ver":
                threading.Thread(target=bajar, args=(p.args["url"],)).start()  # y contesta sin esperar a tenerla
                return 200, [TEXTO], pagina("Gracias")
        h, = self.mirar(responder)
        self.assertEqual((h.tipo, h.severidad, h.confianza, h.parametro), ("ssrf", "media", "confirmada", "url"))
        self.assertIn("127.0.0.1", h.evidencia)

    def test_si_ademas_ensena_lo_que_encuentra_es_mas_grave(self):
        h, = self.mirar(lambda p: (200, [TEXTO], pagina(bajar(p.args["url"]))) if p.ruta == "/ver" else None)
        self.assertEqual((h.severidad, h.confianza), ("alta", "confirmada"))
        self.assertIn("enseña", h.descripcion)

    def test_un_equipo_sin_el_http_delante(self):
        h, = self.mirar(lambda p: (200, [TEXTO], pagina(bajar(f"http://{p.args['host']}"))) if p.ruta == "/ver" and ":" in p.args["host"].split("/")[0] and "//" not in p.args["host"] else None, "/ver?host=fotos.acme.example")
        self.assertEqual(h.parametro, "host")

    def test_un_filtro_que_solo_mira_como_empieza(self):
        h, = self.mirar(lambda p: (200, [TEXTO], pagina(bajar(p.args["url"]) if p.args["url"].startswith("http://fotos.acme.example") and "@" in p.args["url"] else "No vale")) if p.ruta == "/ver" else None)
        self.assertIn("fotos.acme.example%40", h.reproducir)

    def test_repetir_la_direccion_o_mandar_a_ella_no_es_abrirla(self):
        self.assertEqual(self.tipos(lambda p: (200, [TEXTO], pagina(f"<a href='{p.args['url']}'>Seguir</a>")) if p.ruta == "/ver" else None), [])
        self.assertEqual(self.tipos(lambda p: (302, [("Location", p.args["url"])], b"") if p.ruta == "/ver" else None), [])

    def test_lo_que_apunta_en_un_registro_hecho_con_java(self):
        """Log4Shell: basta con que escriba en su registro el nombre del navegador."""
        def responder(p):
            if m := re.search(r"\$\{jndi:ldap://([^:]+):(\d+)/(\w+)\}", p.cabeceras.get("User-Agent", "")):
                threading.Thread(target=buscar_por_ldap, args=m.groups()).start()
        h, = self.mirar(responder)
        self.assertEqual((h.tipo, h.severidad, h.confianza, h.parametro), ("log4shell", "critica", "confirmada", "User-Agent"))

    def test_en_internet_no_se_abre_ningun_puerto_y_se_dice(self):
        with mock.patch.object(llamadas, "es_privada", return_value=False), mock.patch.object(llamadas, "Oyente") as oyente:
            self.assertEqual(self.tipos(lambda _: None), [])
        oyente.assert_not_called()
        self.assertIn("--escucha", " ".join(self.ctx.estado.notas))

    def test_con_una_direccion_dada_a_mano_si(self):
        with socket.create_server(("127.0.0.1", 0)) as s:
            puerto = s.getsockname()[1]
        with mock.patch.object(llamadas, "es_privada", return_value=False):
            h, = self.mirar(lambda p: (200, [TEXTO], pagina(bajar(p.args["url"]))) if p.ruta == "/ver" else None, escucha=f"127.0.0.1:{puerto}")
        self.assertIn("127.0.0.1", h.evidencia)
        self.assertEqual([o.sitio for o in self.ctx.oyentes.values()], [f"127.0.0.1:{puerto}"])

    def test_para_repetirlo_va_un_servidor_de_quien_lo_repite(self):
        """El de aquí deja de escuchar al acabar."""
        def con_java(p):
            if m := re.search(r"\$\{jndi:ldap://([^:]+):(\d+)/(\w+)\}", p.cabeceras.get("Referer", "")):
                threading.Thread(target=buscar_por_ldap, args=m.groups()).start()
        for responder, que in ((lambda p: (200, [TEXTO], pagina(bajar(p.args["url"]))) if p.ruta == "/ver" else None, f"url=http://{TU_SERVIDOR}/ojo"), (con_java, f"jndi:ldap://{TU_SERVIDOR}/ojo")):
            h, = self.mirar(responder)
            orden = unquote(h.reproducir)
            self.assertIn(que, orden)
            self.assertIn(TU_SERVIDOR, h.descripcion)
            for o in self.ctx.oyentes.values():
                self.assertNotIn(o.sitio, orden)

    def test_no_quita_la_cabecera_que_pide_el_programa(self):
        self.mirar(lambda _: None, alcance="@agente: caza-de-ana\n@cabecera: X-Api-Version: ana\n{base}")
        self.assertEqual({p.cabeceras.get("User-Agent") for p in self.sitio.peticiones}, {"caza-de-ana"})
        self.assertEqual({p.cabeceras.get("X-Api-Version") for p in self.sitio.peticiones}, {"ana"})
        self.assertTrue(any("jndi" in p.cabeceras.get("Referer", "") for p in self.sitio.peticiones))

    def test_el_puerto_se_cierra_al_acabar(self):
        self.mirar(lambda _: None)
        self.ctx.cerrar()
        self.assertEqual([o for o in self.ctx.oyentes.values() if o.abierto], [])


class Personas(ConSitio):
    """Lo que se escribe en un formulario lo abre después otra persona, en una página que no se ve desde fuera."""
    BUZON = "<form method=post action=/quejas><input name=asunto><textarea name=texto></textarea><button>Enviar</button></form>"

    def buzon(self, escapar=lambda t: t, espera=0.5):
        def abrir(texto):
            time.sleep(espera)
            for url in re.findall(r"<script src=([^>]+)>", texto):
                bajar(url, **{"User-Agent": "Mozilla/5.0 Firefox"})

        def responder(p):
            if p.ruta == "/quejas" and p.metodo == "POST":
                threading.Thread(target=abrir, args=(escapar(parse_qs(p.cuerpo.decode())["texto"][0]),)).start()
                return 200, [TEXTO], pagina("Alguien lo leerá")
            return (200, [TEXTO], pagina(self.BUZON)) if p.ruta in ("/", "/quejas") else None
        return responder

    def test_se_ejecuta_en_el_navegador_de_quien_lo_lee(self):
        h, = self.mirar(self.buzon(), formularios=True)
        self.assertEqual((h.tipo, h.severidad, h.confianza, h.parametro), ("xss-ciego", "alta", "confirmada", "texto"))
        self.assertIn("Firefox", h.evidencia)
        self.assertEqual(h.fase, "llamadas")

    def test_si_se_escapa_no(self):
        self.assertEqual(self.tipos(self.buzon(lambda t: t.replace("<", "&lt;")), formularios=True), [])

    def test_sin_pedirlo_no_se_envia_nada(self):
        self.assertEqual(self.tipos(self.buzon()), [])
        self.assertEqual({p.metodo for p in self.sitio.peticiones}, {"GET"})


class ConNuclei(unittest.TestCase):
    """En internet quien escucha es nuclei: aquí solo se le dice qué tiene que pedir."""

    def preparar(self, *rutas, **opciones):
        self.enterContext(mock.patch.object(llamadas, "es_privada", return_value=False))
        ctx = contexto_de_web(self, 8099, *rutas, **opciones)
        base = "http://127.0.0.1:8099"
        ctx.estado.webs[base]["ip"] = "203.0.113.9"
        return ctx, base

    def test_una_plantilla_por_parametro_que_parezca_una_direccion(self):
        ctx, base = self.preparar("/ver?url=http://a.example/x&n=2", "/lista?pagina=3")
        (ident, (texto, hallazgo)), = llamadas.para_nuclei(ctx, base).items()
        plantilla = json.loads(texto)
        self.assertEqual(plantilla["id"], ident)
        self.assertEqual(plantilla["http"][0]["path"], ["{{BaseURL}}/ver?url=http%3A%2F%2F{{interactsh-url}}%2F&n=2"])
        self.assertEqual((hallazgo.tipo, hallazgo.parametro, hallazgo.severidad), ("ssrf", "url", "media"))

    def test_nada_que_nuclei_pueda_tomar_por_una_orden_suya(self):
        ctx, base = self.preparar("/ver?url={{rand_int(1,9)}}", "/ver2?a={{x}}&url=y")
        self.assertEqual(llamadas.para_nuclei(ctx, base), {})

    def test_sin_permiso_para_usar_esos_servidores_no(self):
        ctx, base = self.preparar("/ver?url=http://a.example/x", oast=False)
        self.assertEqual(llamadas.para_nuclei(ctx, base), {})

    def test_su_resultado_se_apunta_como_propio(self):
        ctx, base = self.preparar("/ver?url=http://a.example/x")
        propias = llamadas.para_nuclei(ctx, base)
        ident, = propias
        linea = json.dumps({"template-id": ident, "info": {"name": "x", "severity": "medium"}, "matched-at": f"{base}/ver?url=x"})
        self.assertTrue(nuclei._anotar(ctx, linea, propias))
        self.assertEqual([h.tipo for h in ctx.estado.hallazgos.values()], ["ssrf"])


class EnSuTanda(test_vulns.NucleiDeMentira):
    def test_van_antes_que_las_demas_y_solo_a_su_sitio(self):
        o, ctx = self.con_sitios()
        ctx.estado.urls[o.url("dev", "/ver?url=http://a.example/x")] = "pagina"
        with mock.patch.object(llamadas, "es_privada", return_value=False):
            objetivos = self.lanzar(ctx)[1]
        pasadas = (ctx.carpeta / "veces").read_text().splitlines()
        self.assertRegex(pasadas[0], rf"^{re.escape(o.url('dev'))}\s*\|\s*ojo-ssrf-\w+\.yaml\s*$")
        self.assertEqual((len(pasadas), objetivos), (2, [o.url("dev")]))


class Orden(unittest.TestCase):
    def test_la_direccion_tiene_que_ser_una_ip(self):
        for mala in ("casa", "10.10.14.3:0", "10.10.14.3:99999", "http://10.10.14.3", "300.1.1.1"):
            codigo, _, error = ojo("escanear", "x.txt", "--escucha", mala)
            self.assertEqual(codigo, 2, mala)
            self.assertIn("quiere una IP tuya", error)
        for buena in ("10.10.14.3", "203.0.113.7:8000", "::1", "[::1]:8000"):
            self.assertNotIn("quiere una IP tuya", ojo("escanear", "/no/existe.txt", "--escucha", buena)[2], buena)


class EnElExamen(unittest.TestCase):
    def test_la_tienda_solo_visita_este_mismo_equipo(self):
        with mock.patch.object(tienda, "HTTPConnection") as abrir:
            for url in ("http://203.0.113.9/", "file:///etc/passwd", "http://127.0.0.1.acme.example/", "http://127.0.0.1@acme.example/", "http://[", ""):
                self.assertEqual(tienda.visitar(url), "")
        abrir.assert_not_called()
