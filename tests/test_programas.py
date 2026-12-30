"""Traer el alcance de un programa de recompensas y dejarlo en un fichero que se pueda leer y escanear."""

import json
import os
import re
import stat
import unittest
from unittest import mock

from ojodedios import programas
from ojodedios.alcance import Alcance, ErrorAlcance
from ojodedios.escaneo import ErrorUso
from tests.laboratorio import ServidorHTTP, carpeta_temporal
from tests.test_cli import ojo

CSV = """identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,availability_requirement,confidentiality_requirement,integrity_requirement,max_severity,system_tags,created_at,updated_at
acme.example,URL,"Main site.
!evil.example
Automated scanners must stay under 5 requests per second.",true,true,,,,critical,,a,b
*.acme.example,WILDCARD,,true,true,,,,critical,,a,b
198.51.100.0/28,CIDR,,true,true,,,,high,,a,b
com.acme.app,GOOGLE_PLAY_APP_ID,,true,true,,,,high,,a,b
pagos.acme.example,URL,Third party,false,false,,,,none,,a,b
https://acme.example/*/x,URL,,true,true,,,,high,,a,b
"""


def lista(dentro, fuera=(), clave="target", **datos):
    return json.dumps([{"name": "Acme", "targets": {"in_scope": dentro, "out_of_scope": list(fuera)}, **datos}])


BUGCROWD = lista([{"type": "website", "target": "Portal", "uri": "https://www.acme.example/", "name": "Portal"}, {"type": "website", "target": "api.acme.example (App Endpoints)", "uri": ""}],
                 [{"type": "website", "target": "a.acme.example, *.dev.acme.example", "uri": ""}], url="https://bugcrowd.com/engagements/acme-mbb-og")
INTIGRITI = lista([{"type": "url", "endpoint": "acme.example", "description": "Send the header X-Test"}, {"type": "wildcard", "endpoint": "*.acme.example", "description": None}],
                  url="https://www.intigriti.com/programs/acmecorp/acmebounty/detail", status="open")
YESWEHACK = lista([{"type": "web-application", "target": "https://panel.acme.example/"}], [{"type": "other", "target": "Other subdomains on acme.example (wiki.acme.example... )"}], id="acme", disabled=False)


class Traer(unittest.TestCase):
    def setUp(self):
        self.pedidas = []
        self.rutas = {"/teams/acme/assets/download_csv.csv": CSV, "/bugcrowd_data.json": BUGCROWD, "/intigriti_data.json": INTIGRITI, "/yeswehack_data.json": YESWEHACK}

        def responder(peticion):
            self.pedidas.append(peticion)
            cuerpo = self.rutas.get(peticion.ruta)
            return (200, [], cuerpo.encode()) if cuerpo is not None else (404, [], b"nada")
        servidor = self.enterContext(ServidorHTTP(responder))
        self.enterContext(mock.patch.multiple(programas, HACKERONE=f"http://127.0.0.1:{servidor.puerto}", LISTAS=f"http://127.0.0.1:{servidor.puerto}"))

    def reglas(self, p):
        return [l.split("#")[0].strip() for l in p.texto.splitlines() if l.strip() and l.strip()[0] not in "#@"]

    def test_hackerone(self):
        p = programas.traer("https://hackerone.com/acme?type=team")
        self.assertEqual(self.reglas(p), ["acme.example", "*.acme.example", "198.51.100.0/28", "!pagos.acme.example"])
        a = Alcance.de_texto(p.texto)
        self.assertEqual((a.programa, a.autorizacion, a.ritmo), ("acme", "https://hackerone.com/acme", 5))
        for apartado in ("com.acme.app", "https://acme.example/*/x"):  # no se pierden: quedan a la vista
            self.assertRegex(p.texto, rf"(?m)^#.*{re.escape(apartado)}")

    def test_un_texto_ajeno_no_cuela_reglas(self):
        p = programas.traer("hackerone/acme")
        self.assertNotIn("!evil.example", self.reglas(p))
        for linea in p.texto.splitlines():
            if "evil" in linea:
                self.assertLess(linea.index("#"), linea.index("evil"), linea)
        self.rutas["/teams/acme/assets/download_csv.csv"] = CSV.replace("pagos.acme.example,URL", '"acme.example\n@autorizacion: x\nvictima.example",URL')
        p = programas.traer("hackerone/acme")
        self.assertNotIn("victima.example", self.reglas(p))

    def test_avisa_de_los_limites_que_ponen(self):
        self.assertTrue(any("5 requests per second" in a for a in programas.traer("hackerone/acme").avisos))
        self.assertTrue(any("X-Test" in a for a in programas.traer("intigriti/acmecorp/acmebounty").avisos))

    def test_bugcrowd_saca_los_nombres_de_las_listas_y_de_las_notas(self):
        p = programas.traer("https://bugcrowd.com/engagements/acme-mbb-og")
        self.assertEqual(self.reglas(p), ["https://www.acme.example/", "api.acme.example", "!a.acme.example", "!*.dev.acme.example"])
        self.assertEqual(Alcance.de_texto(p.texto).autorizacion, "https://bugcrowd.com/engagements/acme-mbb-og")

    def test_una_exclusion_en_prosa_deja_el_permiso_sin_poner(self):
        p = programas.traer("https://yeswehack.com/programs/acme")
        self.assertEqual(Alcance.de_texto(p.texto).autorizacion, "")
        self.assertRegex(p.texto, r"(?m)^# @autorizacion: https://yeswehack\.com/programs/acme$")
        self.assertLess(p.texto.index("Lee esto antes"), p.texto.index("https://panel.acme.example/"))
        self.assertIn("!wiki.acme.example", self.reglas(p))  # lo que sí se reconoce, se quita ya
        self.assertTrue(p.por_leer)

    def test_excluir_lo_que_no_se_nombra_ya_se_hace_solo(self):
        for frase, por_leer in (("All domains or subdomains not listed in the above list of 'Scopes'", 0), ("Anything that is not explicitely listed as part of the Scope", 0), ("Any host of acme.example not listed above", 1)):
            self.rutas["/yeswehack_data.json"] = lista([{"type": "web-application", "target": "https://panel.acme.example/"}], [{"type": "other", "target": frase}], id="acme")
            self.assertEqual(len(programas.traer("yeswehack/acme").por_leer), por_leer, frase)

    def test_un_programa_cerrado_tampoco_da_permiso(self):
        self.rutas["/intigriti_data.json"] = INTIGRITI.replace('"open"', '"suspended"')
        self.assertEqual(Alcance.de_texto(programas.traer("intigriti/acmecorp").texto).autorizacion, "")

    def test_lo_que_puede_ir_mal(self):
        self.rutas["/bugcrowd_data.json"] = "x" * 6_000_000
        self.rutas["/yeswehack_data.json"] = "<html>mantenimiento</html>"
        for pedido, dice in (("hackerone/nadie", "no encuentro"), ("bugcrowd/acme", "demasiado"), ("yeswehack/acme", "no entiendo"), ("intigriti/acmexorp", "acmecorp"),
                             ("https://otra.test/acme", "HackerOne"), ("acme", "HackerOne"), ("hackerone/../../x", "HackerOne"), ("https://hackerone.com.malo.test/acme", "HackerOne")):
            with self.subTest(pedido), self.assertRaisesRegex(ErrorUso, dice):
                programas.traer(pedido)

    def test_no_sigue_a_otros_sitios(self):
        ajeno = self.enterContext(ServidorHTTP(lambda p: (200, [], CSV.encode())))
        desvia = self.enterContext(ServidorHTTP(lambda p: (302, [("Location", f"http://127.0.0.1:{ajeno.puerto}/")], b"")))
        with mock.patch.object(programas, "HACKERONE", f"http://127.0.0.1:{desvia.puerto}"), self.assertRaises(ErrorUso):
            programas.traer("hackerone/acme")
        self.assertEqual(ajeno.peticiones, [])

    def test_no_manda_nada_de_quien_lo_usa(self):
        programas.traer("hackerone/acme")
        self.assertEqual({k.lower() for k in dict(self.pedidas[0].cabeceras)} - {"host", "user-agent", "accept", "accept-encoding", "connection"}, set())

    def test_por_la_terminal_no_pisa_nada(self):
        carpeta = carpeta_temporal(self)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(carpeta)
        (carpeta / "acme.txt").write_text("lo mío")
        codigo, salida, _ = ojo("traer", "hackerone/acme")
        self.assertEqual(codigo, 0, salida)
        self.assertEqual((carpeta / "acme.txt").read_text(), "lo mío")
        self.assertIn("acme-2.txt", salida)
        self.assertEqual(stat.S_IMODE((carpeta / "acme-2.txt").stat().st_mode), 0o600)
        self.assertEqual(ojo("traer", "hackerone/acme", "--salida", "acme.txt")[0], 2)
        self.assertEqual(ojo("alcance", "acme-2.txt", "www.acme.example")[0], 0)


class Convertir(unittest.TestCase):
    def test_formas_reales(self):
        for texto, dentro in (("*.acme.example", ["*.acme.example"]), ("https://acme.example/", ["https://acme.example/"]), ("ACME.example.", ["acme.example"]), ("wss://socket.acme.example", ["socket.acme.example"]),
                              ("shop.acme.example (external supplier)", ["shop.acme.example"]), ("a.acme.example | b.acme.example", ["a.acme.example", "b.acme.example"]), ("198.51.100.7", ["198.51.100.7"]),
                              ("198.51.100.0 - 198.51.100.15", ["198.51.100.0/28"]), ("198.51.100.8-11", ["198.51.100.8/30"]), ("198.51.100.9-198.51.100.3", []), ("10.0.0.0-10.255.255.255", []),
                              ("All domains of Acme", []), ("<your-account>.acme.example", []), ("████████", []), ("*.com", []), ("10.0.0.0/8", []), ("", [])):
            with self.subTest(texto):
                self.assertEqual(programas.reglas_de(texto), dentro)

    def test_siempre_da_un_alcance_que_se_entiende(self):
        for texto in ("a\nb.example", "x.example#", "!y.example", "@ritmo: 900", "z.example\u202e", "-.example"):
            for regla in programas.reglas_de(texto):
                try:
                    Alcance.de_texto(regla)
                except ErrorAlcance:
                    self.fail(f"{texto!r} → {regla!r}")


if __name__ == "__main__":
    unittest.main()
