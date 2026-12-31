"""Lo que se exporta: que GitHub no lo rechace y que cada fallo siga diciendo dónde está."""

import json
import unittest
from urllib.parse import urlsplit

from ojodedios.informe import exportar
from ojodedios.modelo import Estado, Hallazgo


def fallo(url="", activo="", tipo="xss", titulo="Escribe lo que le llega", severidad="alta", **datos) -> Hallazgo:
    return Hallazgo(tipo, titulo, severidad, "confirmada", activo, url=url, **datos)


class Sarif(unittest.TestCase):
    def de(self, *hallazgos: Hallazgo) -> dict:
        e = Estado("Programa de Acme")
        for h in hallazgos:
            e.agregar(h)
        return json.loads(exportar.exportar(e, "sarif"))["runs"][0]

    def test_cada_direccion_va_como_un_fichero_y_entera_en_el_mensaje(self):
        """GitHub solo sabe de ficheros de un repositorio: con «https:» delante, o con «a.test:» que parece lo mismo, rechaza la subida entera."""
        casos = {
            "https://tienda.acme.test:8443/buscar?q=1&a=http://b.test/c#x": "tienda.acme.test%3A8443/buscar",
            "https://acme.test/": "acme.test",
            "http://[2001:db8::1]:80/a b/../../etc/passwd": "%5B2001%3Adb8%3A%3A1%5D%3A80/a%20b/etc/passwd",
            "https://acme.test/%2e%2e/%2Fetc/ñ/%zz": "acme.test/etc/%C3%B1/%25zz",
            "https://ana:clave@acme.test/x": "acme.test/x",
        }
        for url, fichero in casos.items():
            with self.subTest(url):
                [r] = self.de(fallo(url))["results"]
                lugar = r["locations"][0]["physicalLocation"]
                self.assertEqual(lugar["artifactLocation"]["uri"], fichero)
                self.assertEqual(urlsplit(fichero).scheme, "")
                self.assertEqual(lugar["region"], {"startLine": 1, "startColumn": 1, "endLine": 1, "endColumn": 2})
                self.assertIn(url, r["message"]["text"])
                self.assertEqual(r["properties"]["url"], url)

    def test_lo_que_no_tiene_direccion_va_en_su_equipo_o_en_el_programa(self):
        ficheros = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in self.de(fallo(activo="10.10.11.5:6379"), fallo(tipo="otro"))["results"]]
        self.assertCountEqual(ficheros, ["10.10.11.5%3A6379", "Programa%20de%20Acme"])

    def test_dos_fallos_en_la_misma_pagina_no_se_toman_por_uno(self):
        huellas = {r["partialFingerprints"]["primaryLocationLineHash"] for r in self.de(*(fallo("https://acme.test/x", parametro=p) for p in ("a", "b")))["results"]}
        self.assertEqual(len(huellas), 2)

    def test_solo_usa_los_niveles_que_entiende_github(self):
        niveles = {r["level"] for r in self.de(*(fallo(f"https://acme.test/{s}", severidad=s) for s in ("critica", "alta", "media", "baja", "info")))["results"]}
        self.assertEqual(niveles, {"error", "warning", "note"})

    def test_el_titulo_de_uno_no_se_lo_lleva_otro_del_mismo_tipo(self):
        """GitHub enseña en cada alerta el título de su regla, no el suyo."""
        uno, otro = (fallo(f"https://acme.test/{n}", tipo="secreto-expuesto", titulo=f"Secreto en contenido público: {n}") for n in ("AWS", "Slack"))
        self.assertEqual(self.de(uno)["tool"]["driver"]["rules"][0]["shortDescription"]["text"], uno.titulo)
        dos = self.de(uno, otro)
        self.assertEqual([r["shortDescription"]["text"] for r in dos["tool"]["driver"]["rules"]], ["Secreto expuesto"])
        for h, r in zip((uno, otro), sorted(dos["results"], key=lambda r: r["message"]["text"])):
            self.assertTrue(r["message"]["text"].startswith(h.titulo))


if __name__ == "__main__":
    unittest.main()
