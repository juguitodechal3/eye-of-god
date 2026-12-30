"""Páginas prohibidas que se abren pidiéndolas de otra forma, y las que solo lo parecen."""

import json
import unittest
from urllib.parse import unquote

from ojodedios.fases import contenido, puertas, rastreo, web
from tests.objetivo import TEXTO, con_sitio, pagina

JSON = ("Content-Type", "application/json")
PANEL = (200, [TEXTO], pagina("<h1>Panel</h1><p>Borrar socios, ver pagos, cambiar precios</p>", "Panel"))
NO_ESTA = (404, [TEXTO], pagina("No está"))
PROHIBIDO = (403, [TEXTO], pagina("<h1>403</h1>Prohibido"))


class Puertas(unittest.TestCase):
    def mirar(self, responder, enlace="/admin", alcance="{base}", **opciones):
        def con_portada(p):
            r = responder(p)
            return r if r is not None else (200, [TEXTO], pagina(f"<a href='{enlace}'>x</a><p>Portada de la tienda</p>")) if p.ruta == "/" else NO_ESTA
        self.ctx, self.sitio = con_sitio(self, con_portada, web, rastreo, puertas, alcance=alcance, **opciones)
        return [h for h in self.ctx.estado.hallazgos.values() if h.tipo == "prohibido-saltado"]

    def test_un_portero_que_mira_la_direccion_letra_por_letra(self):
        h, = self.mirar(lambda p: PROHIBIDO if p.ruta == "/admin" else PANEL if p.ruta == "/./admin" else None)
        self.assertEqual((h.url, h.severidad, h.confianza), (f"{self.sitio.base}/admin", "alta", "probable"))
        self.assertEqual(h.reproducir, f"curl -sk -i {self.sitio.base}/admin; curl -sk -i --path-as-is {self.sitio.base}/./admin")
        self.assertIn("403", h.evidencia)

    def test_una_letra_codificada(self):
        h, = self.mirar(lambda p: PROHIBIDO if p.ruta == "/admin" else PANEL if unquote(p.ruta) == "/admin" else None)
        self.assertIn("%61dmin", h.reproducir)

    def test_se_fia_de_quien_dice_venir_de_dentro_y_dice_con_que_cabecera(self):
        def responder(p):
            if p.ruta == "/admin":
                return PANEL if p.cabeceras.get("X-Real-IP") == "127.0.0.1" else PROHIBIDO
        h, = self.mirar(responder)
        self.assertIn("X-Real-IP: 127.0.0.1", h.reproducir)
        self.assertNotIn("X-Forwarded-For", h.reproducir)

    def test_la_cabecera_que_cambia_la_direccion(self):
        def responder(p):
            if p.ruta == "/admin":
                return PROHIBIDO
            if p.ruta == "/" and p.cabeceras.get("X-Original-URL"):
                return PANEL if p.cabeceras["X-Original-URL"] == "/admin" else NO_ESTA
        h, = self.mirar(responder)
        self.assertIn("X-Original-URL: /admin", h.reproducir)

    def test_una_version_vieja_de_la_api_sin_vigilar(self):
        def responder(p):
            if p.ruta == "/api/v3/clientes":
                return 401, [JSON], b'{"error": "falta el token"}'
            if p.ruta == "/api/v1/clientes":
                return 200, [JSON], json.dumps([{"nombre": "Ana"}, {"nombre": "Bruno"}]).encode()
        h, = self.mirar(responder, "/api/v3/clientes")
        self.assertIn("versión vieja", h.titulo)
        self.assertIn("/api/v1/clientes", h.reproducir)

    def test_el_sitio_entero_cerrado(self):
        h, = self.mirar(lambda p: PANEL if p.cabeceras.get("X-Forwarded-For") == "127.0.0.1" else PROHIBIDO)
        self.assertEqual(h.url, f"{self.sitio.base}/")

    def test_varias_con_el_mismo_truco_son_un_solo_hallazgo(self):
        rutas = ("/admin", "/interno", "/panel")
        def responder(p):
            if p.ruta == "/":
                return 200, [TEXTO], pagina("".join(f"<a href='{r}'>x</a>" for r in rutas))
            return PROHIBIDO if p.ruta in rutas else (200, [TEXTO], pagina(f"Datos de {p.ruta} por dentro")) if p.ruta.endswith("/") and p.ruta[:-1] in rutas else None
        h, = self.mirar(responder)
        self.assertIn("/interno", h.evidencia)
        self.assertIn("/panel", h.evidencia)

    # ---- lo que solo lo parece ----

    def test_un_sitio_que_ensena_lo_mismo_a_cualquier_ruta(self):
        for cuerpo in ("<p>Busca otra cosa</p>", "<p>Portada de la tienda</p>"):
            self.assertEqual(self.mirar(lambda p, c=cuerpo: PROHIBIDO if p.ruta == "/admin" else (200, [TEXTO], pagina(c)) if p.ruta != "/" else None), [])

    def test_si_repite_la_ruta_tampoco(self):
        self.assertEqual(self.mirar(lambda p: PROHIBIDO if p.ruta == "/admin" else (200, [TEXTO], pagina(f"No hay nada en {p.ruta}")) if p.ruta != "/" else None), [])

    def test_si_pide_entrar_o_lo_niega_con_buenas_palabras(self):
        for cuerpo in ("<form><input name=u><input type=password name=c></form>", "<p>Acceso denegado</p>", "<p>You are not authorized</p>"):
            self.assertEqual(self.mirar(lambda p, c=cuerpo: PROHIBIDO if p.ruta == "/admin" else (200, [TEXTO], pagina(c)) if p.ruta == "/admin/" else None), [])

    def test_una_que_a_veces_abre_sola(self):
        veces = []
        def responder(p):
            if p.ruta == "/admin":
                veces.append(1)
                return PROHIBIDO if len(veces) < 3 else PANEL
            return PANEL if p.ruta == "/admin/" else None
        self.assertEqual(self.mirar(responder), [])

    # ---- buenas maneras ----

    def test_solo_mira_y_no_toca_lo_que_cambia_cosas(self):
        self.mirar(lambda p: PROHIBIDO if p.ruta != "/" else None, "/admin/borrar")
        self.assertEqual({p.metodo for p in self.sitio.peticiones}, {"GET"})
        self.assertEqual([p.objetivo for p in self.sitio.peticiones if "borrar" in p.objetivo], [])

    def test_hay_un_tope_y_lo_dice(self):
        def responder(p):
            return (200, [TEXTO], pagina("".join(f"<a href='/zona{chr(97 + n)}'>x</a>" for n in range(14)))) if p.ruta == "/" else PROHIBIDO
        self.mirar(responder)
        self.assertIn("4 páginas prohibidas", " ".join(self.ctx.estado.notas))

    def test_tambien_las_que_se_encuentran_sin_enlazar(self):
        ctx, sitio = con_sitio(self, lambda p: PROHIBIDO if p.ruta == "/admin" else PANEL if p.ruta == "/admin/" else (200, [TEXTO], pagina("Hola")) if p.ruta == "/" else NO_ESTA, web, contenido, puertas)
        self.assertEqual([h.url for h in ctx.estado.hallazgos.values() if h.tipo == "prohibido-saltado"], [f"{sitio.base}/admin"])
