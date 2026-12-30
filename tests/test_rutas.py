"""Los datos que viajan dentro de la ruta: «/libro/3» en vez de «/libro?id=3»."""

import html
import json
import unittest
from urllib.parse import unquote

from ojodedios.fases import rastreo, vulns, web
from ojodedios.informe.reporte import reporte
from ojodedios.informe.texto import es_de_parametro
from tests.objetivo import TEXTO, con_sitio, pagina

JSON = ("Content-Type", "application/json")
CODIGO = ("Content-Type", "application/javascript")


class ConSitio(unittest.TestCase):
    def mirar(self, atender, *fases):
        """`atender(ruta)` recibe la ruta ya descifrada y devuelve (estado, cabeceras, texto)."""
        def responder(p):
            estado, cabeceras, texto = atender(unquote(p.ruta))
            return estado, cabeceras, texto.encode()
        self.ctx, self.sitio = con_sitio(self, responder, *(fases or (web, rastreo, vulns)))
        return {(h.tipo, h.parametro): h for h in self.ctx.estado.hallazgos.values()}

    def con_enlaces(self, *enlaces):
        return 200, [TEXTO], pagina("".join(f'<a href="{e}">x</a>' for e in enlaces)).decode()


class EnLaRuta(ConSitio):
    def test_una_comilla_en_la_ruta_rompe_la_consulta(self):
        def atender(ruta):
            if ruta.startswith("/libro/"):
                return (500, [TEXTO], "SQLSTATE[42000]: Syntax error") if ruta.count("'") % 2 else (200, [TEXTO], "<h1>Ilíada</h1>")
            return self.con_enlaces("/libro/3") if ruta == "/" else (404, [TEXTO], "No está")
        h = self.mirar(atender)[("inyeccion-sql", "/libro/{aquí}")]
        self.assertIn("/libro/3%27", h.reproducir)
        self.assertTrue(es_de_parametro(h))
        self.assertIn("/libro/{here}", reporte(h, self.ctx.estado, ingles=True))
        self.assertNotIn("aquí", reporte(h, self.ctx.estado, ingles=True).split("Tool output")[0])

    def test_un_fichero_en_la_ruta_se_cambia_por_otro_del_servidor(self):
        def atender(ruta):
            if ruta.endswith("../etc/passwd"):
                return 200, [("Content-Type", "text/plain")], "root:x:0:0:root:/root:/bin/sh\n"
            return self.con_enlaces("/ver/guia.txt") if ruta == "/" else (200, [("Content-Type", "text/plain")], "Guía") if ruta == "/ver/guia.txt" else (404, [TEXTO], "No está")
        self.assertIn(("lectura-de-ficheros", "/ver/{aquí}"), self.mirar(atender))

    def test_la_pagina_de_no_esta_repite_la_ruta_sin_escaparla(self):
        def atender(ruta):
            return (200, [TEXTO], "<h1>Hola</h1>") if ruta == "/" else (404, [TEXTO], f"<p>No existe {ruta}</p>")
        h = self.mirar(atender)[("xss-reflejado", "/{aquí}")]
        self.assertIn("%3Cx%3E", h.reproducir)

    def test_si_la_escapa_no_hay_fallo(self):
        def atender(ruta):
            return self.con_enlaces("/libro/3") if ruta == "/" else (200 if ruta == "/libro/3" else 404, [TEXTO], f"<p>{html.escape(ruta)}</p>")
        self.assertEqual([t for t, _ in self.mirar(atender) if t != "cabeceras"], [])


class HuecosDelCodigo(ConSitio):
    """El JavaScript escribe «/api/clientes/${id}»: con un 1 en el hueco ya se puede preguntar."""

    def atender(self, ruta):
        if ruta == "/":
            return 200, [TEXTO], pagina("<script src=/app.js></script>").decode()
        if ruta == "/app.js":
            return 200, [CODIGO], "fetch(`/api/clientes/${id}`); fetch(`/api/avisos/${id}`); fetch(`/api/borrar/${id}`)"
        if ruta == "/api/clientes/1":
            return 200, [JSON], json.dumps([{"nombre": f"P{n}", "correo": f"p{n}@olimpo.example", "telefono": "600123123", "password_hash": "5f4dcc3b5aa765d61d8327deb882cf99"} for n in range(3)])
        return 404, [TEXTO], "No está"

    def test_se_abre_con_un_uno_y_se_ve_lo_que_ensena(self):
        hallazgos = self.mirar(self.atender, web, rastreo)
        self.assertEqual([h.url for (tipo, _), h in hallazgos.items() if tipo == "datos-expuestos"], [f"{self.sitio.base}/api/clientes/1"])
        self.assertIn(f"{self.sitio.base}/api/clientes/1", self.ctx.estado.urls)

    def test_si_no_hay_nada_detras_no_se_apunta(self):
        self.mirar(self.atender, web, rastreo)
        self.assertNotIn(f"{self.sitio.base}/api/avisos/1", self.ctx.estado.urls)

    def test_lo_que_cambia_cosas_no_se_abre(self):
        self.mirar(self.atender, web, rastreo)
        self.assertNotIn("/api/borrar/1", [p.ruta for p in self.sitio.peticiones])
