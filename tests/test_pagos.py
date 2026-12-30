"""Lo que hace falta para cobrar un fallo: si se suele pagar, qué nota lleva, a quién se avisa y por dónde seguir a mano."""

import unittest
from pathlib import Path
from unittest import mock

from ojodedios import informe
from ojodedios.analisis.avisar import leer
from ojodedios.analisis.cvss import nota
from ojodedios.fases import contenido, web
from ojodedios.informe import pagos, texto
from ojodedios.informe.ingles import INGLES
from ojodedios.informe.reporte import reporte
from ojodedios.programa import panel
from tests.laboratorio import carpeta_temporal
from tests.objetivo import TEXTO, con_sitio, pagina
from tests.test_despues import fallo, hecho


def en_internet(caso):
    caso.enterContext(mock.patch.object(texto, "es_privada", return_value=False))


class Nota(unittest.TestCase):
    def test_como_la_calculadora_oficial(self):
        for vector, esperada in (("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8), ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1), ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0), ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
                                 ("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1), ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5), ("AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:L/A:N", 7.6), ("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
                                 ("AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", 9.1), ("AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 7.5), ("AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 4.6)):
            self.assertEqual(nota(f"CVSS:3.1/{vector}"), esperada, vector)

    def test_lo_que_no_es_un_vector_no_tiene_nota(self):
        for texto_ in ("", "9.8", "CVSS:3.1/AV:N", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"):
            self.assertIsNone(nota(texto_), texto_)

    def test_sale_en_el_reporte(self):
        for ingles in (False, True):
            self.assertRegex(reporte(fallo("xss-reflejado"), hecho(), ingles), r"CVSS 6\.1, `CVSS:3\.1/")


class SePaga(unittest.TestCase):
    def test_hay_respuesta_para_todos(self):
        for tipo in INGLES:
            nivel, porque = pagos.se_paga(fallo(tipo))
            self.assertIn(nivel, (pagos.SI, pagos.DEPENDE, pagos.NO), tipo)
            self.assertTrue(porque, tipo)
        repetidos = [t for t in INGLES if sum(t in grupo for grupo in (pagos.SUELE, pagos.SEGUN, pagos.POCO)) != 1]
        self.assertEqual(repetidos, [])

    def test_los_de_siempre(self):
        for tipo, nivel in (("inyeccion-sql", pagos.SI), ("permisos-entre-cuentas", pagos.SI), ("redireccion-abierta", pagos.DEPENDE), ("cabeceras", pagos.NO), ("cookie-insegura", pagos.NO)):
            self.assertEqual(pagos.se_paga(fallo(tipo))[0], nivel, tipo)

    def test_lo_que_solo_informa_no_se_paga_y_lo_dudoso_hay_que_probarlo_antes(self):
        self.assertEqual(pagos.se_paga(fallo("inyeccion-sql", severidad="info"))[0], pagos.NO)
        self.assertIn("demuéstralo", pagos.se_paga(fallo("inyeccion-sql", confianza="probable"))[1])
        self.assertNotIn("demuéstralo", pagos.se_paga(fallo("inyeccion-sql"))[1])

    def test_uno_que_no_esta_en_la_lista_va_por_su_gravedad(self):
        for severidad, nivel in (("critica", pagos.SI), ("media", pagos.DEPENDE), ("info", pagos.NO)):
            self.assertEqual(pagos.se_paga(fallo("nuclei:cosa", severidad=severidad))[0], nivel)

    def test_sale_en_los_informes_y_en_el_panel(self):
        carpeta, h = Path(carpeta_temporal(self)), fallo("inyeccion-sql")
        e = hecho(h)
        for dentro, esta in ((True, self.assertNotIn), (False, self.assertIn)):  # en una red de casa o en un laboratorio no hay nada que cobrar
            with mock.patch.object(texto, "es_privada", return_value=dentro):
                informe.escribir(e, carpeta)
                e.guardar(carpeta / "estado.json")
                for fichero in ("informe.html", "informe.md"):
                    esta(pagos.SI, (carpeta / fichero).read_text(), fichero)
                self.assertEqual(panel.fallos(carpeta)["fallos"][0]["paga"], "" if dentro else pagos.SI)


class AQuienAvisar(unittest.TestCase):
    TXT = "# hola\r\nContact: mailto:seguridad@acme.com\r\ncontact: https://acme.com/fallos\nPolicy: https://acme.com/reglas\nExpires: 2027-05-01T00:00:00Z\nEncryption: https://acme.com/clave\n"

    def test_lee_lo_que_importa(self):
        self.assertEqual(leer(self.TXT), {"contacto": ["seguridad@acme.com", "https://acme.com/fallos"], "reglas": "https://acme.com/reglas", "caduca": "2027-05-01"})

    def test_lo_que_no_es_un_security_txt_no_vale(self):
        for malo in ("", "<html>Contact: nosotros</html>", "Contact: llámanos", "Contact: javascript:alert(1)", "Policy: https://acme.com/x", "x" * 100_000):
            self.assertIsNone(leer(malo), malo[:40])

    def test_se_apunta_al_mirar_el_sitio_y_sale_en_el_informe(self):
        en_internet(self)
        ctx, sitio = con_sitio(self, lambda p: (200, [("Content-Type", "text/plain")], self.TXT.encode()) if p.ruta == "/.well-known/security.txt" else (404, [TEXTO], pagina("No está")), web, contenido)
        self.assertEqual(ctx.estado.webs[sitio.base]["avisar"]["reglas"], "https://acme.com/reglas")
        informe.escribir(ctx.estado, ctx.carpeta)
        for fichero in ("informe.html", "informe.md"):
            escrito = (ctx.carpeta / fichero).read_text()
            for dato in ("seguridad@acme.com", "https://acme.com/reglas"):
                self.assertIn(dato, escrito, fichero)


class AMano(unittest.TestCase):
    def escrito(self, *raices):
        carpeta, e = Path(carpeta_temporal(self)), hecho()
        e.raices = {r: {} for r in raices}
        informe.escribir(e, carpeta)
        return (carpeta / "informe.html").read_text()

    def test_enlaces_a_buscadores_de_cada_dominio(self):
        en_internet(self)
        escrito = self.escrito("acme.com")
        for trozo in ("github.com/search", "web.archive.org", "site%3Aacme.com", "crt.sh"):
            self.assertIn(trozo, escrito)

    def test_en_un_laboratorio_no_salen(self):
        self.assertNotIn("github.com/search", self.escrito("cohort.htb"))
