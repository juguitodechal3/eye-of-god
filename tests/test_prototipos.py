"""Páginas cuyo JavaScript deja cambiar el molde de todos los objetos desde la dirección."""

import unittest
from urllib.parse import urlsplit

from ojodedios.fases import navegador as fase
from tests import test_navegador

# Como hacen muchas bibliotecas viejas: «a[b][c]=1» pasa a ser {a: {b: {c: 1}}}, sin mirar cómo se llama cada cosa.
MONTAR = """function montar(texto, limpio) {
    const todo = {};
    for (const [nombre, valor] of new URLSearchParams(texto)) {
        const partes = nombre.split(/[[\\].]+/).filter(Boolean);
        if (limpio && partes.some(p => p === "__proto__" || p === "constructor")) continue;
        let donde = todo;
        while (partes.length > 1) { const p = partes.shift(); donde = donde[p] = donde[p] || {}; }
        donde[partes[0]] = valor;
    }
    return todo;
}
"""


class ConGuion(test_navegador.ConWeb):
    def mirar(self, guion):
        ctx = self.web({"/": f"<p>Tienda</p><script>{MONTAR}{guion}</script>"}, "/")
        fase.ejecutar(ctx)
        return [h for h in ctx.estado.hallazgos.values() if h.severidad != "info"]


@unittest.skipIf(test_navegador.FALTA, test_navegador.FALTA)
class SeDeja(ConGuion):
    def test_por_los_parametros_y_por_lo_de_detras_de_la_almohadilla(self):
        for guion, sitio in (("montar(location.search)", "?"), ("montar(location.hash.slice(1))", "#")):
            h, = self.mirar(guion)
            self.assertEqual((h.tipo, h.severidad, h.confianza, urlsplit(h.url).path), ("prototipo-contaminable", "baja", "confirmada", "/"), guion)
            self.assertIn(f"{sitio}__proto__", h.reproducir)


@unittest.skipIf(test_navegador.FALTA, test_navegador.FALTA)
class SeUsa(ConGuion):
    def test_si_la_pagina_usa_lo_que_se_cuela_se_ejecuta_codigo(self):
        h, = self.mirar("montar(location.search); const ajustes = {}; if (ajustes.transport_url) { const g = document.createElement('script'); g.src = ajustes.transport_url; document.body.append(g); }")
        self.assertEqual((h.severidad, h.confianza), ("media", "confirmada"))
        self.assertIn("transport_url", h.reproducir)


@unittest.skipIf(test_navegador.FALTA, test_navegador.FALTA)
class ASalvo(ConGuion):
    def test_quien_aparta_esos_nombres_o_no_los_monta_esta_a_salvo(self):
        for guion in ("montar(location.search + '&' + location.hash.slice(1), true)", "Object.fromEntries(new URLSearchParams(location.search))", "Object.prototype.deSiempre = 1"):
            self.assertEqual(self.mirar(guion), [], guion)
