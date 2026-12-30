"""Cachés que guardan para todos lo que manda uno, o que enseñan a cualquiera lo privado de una cuenta."""

import re
import threading
import unittest
from urllib.parse import unquote

from ojodedios.fases import cache, rastreo, vulns, web
from ojodedios.sesion import Sesion
from tests.objetivo import TEXTO, con_sitio, pagina


class ConCache:
    """Un sitio con una caché delante. `clave(p)` es lo que la caché mira para saber si es la misma página."""

    def __init__(self, sitio, clave=lambda p: p.objetivo, solo=lambda p: True):
        self.sitio, self.clave, self.solo, self.guardadas, self.cerrojo = sitio, clave, solo, {}, threading.Lock()

    def __call__(self, p):
        with self.cerrojo:
            if guardada := self.guardadas.get(self.clave(p)):
                return guardada[0], [*guardada[1], ("X-Cache", "HIT")], guardada[2]
            estado, cabeceras, cuerpo = self.sitio(p)
            if self.solo(p):
                self.guardadas[self.clave(p)] = estado, cabeceras, cuerpo
            return estado, [*cabeceras, ("X-Cache", "MISS")], cuerpo


def de_quien_diga(p):
    """Saca de una cabecera el sitio del que carga su código."""
    return 200, [TEXTO], pagina(f"<script src='//{p.cabeceras.get('X-Forwarded-Host') or p.host}/app.js'></script><p>Hola</p>")


def que_repite_su_direccion(escapar):
    return lambda p: (200, [TEXTO], pagina(f"<link rel=canonical href='{escapar(unquote(p.objetivo))}'><p>Hola</p>"))


class Envenenada(unittest.TestCase):
    def mirar(self, sitio):
        self.ctx, self.sitio = con_sitio(self, sitio, web, rastreo, vulns)
        return {h.tipo: h for h in self.ctx.estado.hallazgos.values() if h.tipo in ("cache-envenenada", "cabecera-host")}

    def test_lo_que_dice_una_cabecera_se_queda_para_los_demas(self):
        delante = ConCache(de_quien_diga)
        h = self.mirar(delante)["cache-envenenada"]
        self.assertEqual((h.severidad, h.confianza, h.parametro), ("alta", "confirmada", "X-Forwarded-Host"))
        self.assertIn("X-Forwarded-Host: ojo", h.reproducir)
        self.assertNotIn("cabecera-host", {h.tipo for h in self.ctx.estado.hallazgos.values()})
        self.assertNotIn(b".example", delante.guardadas["/"][2])  # la portada de verdad sigue limpia

    def test_si_no_se_guarda_solo_es_una_pista(self):
        h, = self.mirar(de_quien_diga).values()
        self.assertEqual((h.tipo, h.severidad, h.confianza), ("cabecera-host", "baja", "revisar"))

    def test_si_la_cache_no_mira_los_parametros_no_se_prueba_nada(self):
        """Ahí, lo que se mandara les saldría a todos los que abran la portada."""
        self.assertEqual(self.mirar(ConCache(de_quien_diga, clave=lambda p: p.ruta)), {})
        self.assertEqual([p for p in self.sitio.peticiones if p.cabeceras.get("X-Forwarded-Host")], [])
        self.assertIn("otras personas", " ".join(self.ctx.estado.notas))

    def sin_utm(self, p):
        return re.sub(r"&utm_\w+=[^&]*", "", p.objetivo)

    def test_un_parametro_de_publicidad_que_la_cache_no_mira(self):
        for escapar, severidad in ((lambda t: t.replace("<", "&lt;").replace("'", "&#39;"), "baja"), (lambda t: t, "alta")):
            h = self.mirar(ConCache(que_repite_su_direccion(escapar), self.sin_utm))["cache-envenenada"]
            self.assertEqual((h.severidad, h.confianza), (severidad, "confirmada"))
            self.assertTrue(h.parametro.startswith("utm_"))

    def test_si_la_cache_si_los_mira_no_hay_fallo(self):
        self.assertEqual(self.mirar(ConCache(que_repite_su_direccion(lambda t: t))), {})

    def test_un_sitio_con_cache_y_sin_fallos(self):
        self.assertEqual(self.mirar(ConCache(lambda p: (200, [TEXTO], pagina("<p>Hola</p>")))), {})

    def test_tambien_en_otras_paginas_si_tienen_cache(self):
        def sitio(p):
            return de_quien_diga(p) if p.ruta == "/blog" else (200, [TEXTO], pagina("<a href=/blog>Blog</a>"))
        self.assertTrue(self.mirar(ConCache(sitio))["cache-envenenada"].url.endswith("/blog"))


class Indiscreta(unittest.TestCase):
    """La página de una cuenta, pedida como si fuera un fichero de estilo: la caché la guarda y se la da a cualquiera."""

    def mirar(self, vale=lambda ruta: ruta.startswith("/cuenta"), guarda=lambda p: p.ruta.endswith(".css"), mas=()):
        def sitio(p):
            if not vale(unquote(p.ruta)):
                return 404, [TEXTO], pagina("No está")
            return 200, [TEXTO], pagina("Hola, Penélope Ruiz. Saldo: 1250 dracmas" if "sid=1" in p.cabeceras.get("Cookie", "") else "Entra para verlo")
        self.ctx, self.sitio = con_sitio(self, ConCache(sitio, solo=guarda), web)
        sesion = Sesion.pegada("A", self.sitio.base, "sid=1")
        sesion.casa = f"{self.sitio.base}/cuenta"
        return cache.indiscreta(self.ctx, self.sitio.base, sesion, [self.sitio.base + r for r in mas])

    def test_lo_privado_acaba_a_la_vista(self):
        h, = self.mirar()
        self.assertEqual((h.tipo, h.severidad, h.confianza), ("cache-indiscreta", "alta", "confirmada"))
        self.assertIn(".css", h.reproducir)
        self.assertNotIn("Penélope", str(h))

    def test_la_primera_que_se_mira_es_la_de_la_cuenta(self):
        self.assertEqual(len(self.mirar(mas=("/a", "/b", "/c", "/d", "/cuenta", "/e"))), 1)

    def test_si_la_cache_no_guarda_eso_no_hay_fallo(self):
        self.assertEqual(self.mirar(guarda=lambda p: False), [])

    def test_si_la_aplicacion_no_se_deja_enganar_tampoco(self):
        self.assertEqual(self.mirar(vale=lambda ruta: ruta == "/cuenta"), [])
