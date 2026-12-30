"""Páginas que cargan código de un dominio que ya no es de nadie."""

import types
import unittest

from ojodedios.fases import rastreo, vulns, web
from tests.laboratorio import ServidorDNS, ServidorHTTP
from tests.objetivo import TEXTO, contexto, pagina


class SinDueno(unittest.TestCase):
    def mirar(self, *guiones, registros=(("com", "NS", "a.nic.com"), ("vivo.com", "NS", "ns.vivo.com"))):
        sitio = self.enterContext(ServidorHTTP(lambda p: (200, [TEXTO], pagina("".join(f"<script src='{g}'></script>" for g in guiones)))))
        dns = self.enterContext(ServidorDNS(list(registros)))
        self.base = f"http://127.0.0.1:{sitio.puerto}"
        ctx = contexto(self, types.SimpleNamespace(dns=dns), self.base)
        for fase in (web, rastreo, vulns):
            fase.ejecutar(ctx)
        return [h for h in ctx.estado.hallazgos.values() if h.tipo == "guion-sin-dueno"]

    def test_quien_compre_ese_dominio_manda_en_la_pagina(self):
        h, = self.mirar("https://cdn.olvidado.com/x.js", "https://cdn.vivo.com/y.js", "/propio.js")
        self.assertEqual((h.activo, h.severidad, h.confianza, h.parametro), (self.base, "alta", "probable", "olvidado.com"))
        self.assertIn("cdn.olvidado.com", h.evidencia)

    def test_los_nombres_de_un_laboratorio_no_son_dominios_por_comprar(self):
        self.assertEqual(self.mirar("http://static.olimpo.htb/x.js", "http://10.0.0.9/x.js", "//localhost/x.js"), [])

    def test_si_el_dns_no_contesta_no_se_dice_nada(self):
        self.assertEqual(self.mirar("https://cdn.olvidado.com/x.js", registros=()), [])
