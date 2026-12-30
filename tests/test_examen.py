import re
import time
import unittest
import urllib.request
from unittest import mock

from ojodedios import examen
from ojodedios.examen import FALLOS, Fallo, corregir
from ojodedios.examen.web import Tienda
from ojodedios.escaneo import cargar
from ojodedios.informe.reporte import reporte
from ojodedios.modelo import Estado, Hallazgo, pasos
from tests.laboratorio import carpeta_temporal
from tests.test_cli import ojo

RAIZ = "http://127.0.0.1:9000"
# Los que hoy se le escapan. Al cazar uno nuevo se quita de aquí; si se escapa uno que ya cazaba, la prueba falla.
SE_ESCAPAN = set()


def estado_con(*hallazgos):
    e = Estado("Examen")
    for tipo, ruta, parametro, severidad in hallazgos:
        e.agregar(Hallazgo(tipo, tipo, severidad, "probable", RAIZ, url=RAIZ + ruta, parametro=parametro))
    return e


class Correccion(unittest.TestCase):
    PLANTADOS = (Fallo("XSS en un enlace", "/noticia", ("xss-reflejado",), "titulo"), Fallo("SQL a ciegas", "/producto", ("inyeccion-sql",), "id"),
                 Fallo("Lo que solo ve un navegador", "/api", ("datos",), necesita="navegador"))

    def corregir(self, *hallazgos, faltan=()):
        return corregir(estado_con(*hallazgos), self.PLANTADOS, faltan)

    def test_cuenta_lo_cazado_y_lo_que_se_escapa(self):
        nota = self.corregir(("xss-reflejado", "/noticia?titulo=x", "titulo", "media"))
        self.assertEqual([f.ruta for f in nota.cazados], ["/noticia"])
        self.assertEqual([f.ruta for f in nota.escapados], ["/producto", "/api"])
        self.assertEqual(nota.falsas, [])

    def test_en_otro_parametro_o_en_otra_ruta_no_vale(self):
        nota = self.corregir(("xss-reflejado", "/noticia?titulo=x", "otro", "media"), ("inyeccion-sql", "/otra?id=1", "id", "alta"))
        self.assertEqual(nota.cazados, [])
        self.assertEqual(len(nota.falsas), 2)

    def test_lo_que_no_estaba_plantado_es_una_falsa_alarma_salvo_que_solo_informe(self):
        nota = self.corregir(("redireccion-abierta", "/sano/ir?destino=/", "destino", "media"), ("cabeceras", "/", "", "info"))
        self.assertEqual([h.tipo for h in nota.falsas], ["redireccion-abierta"])

    def test_lo_que_no_se_pudo_mirar_no_baja_la_nota(self):
        nota = self.corregir(("xss-reflejado", "/noticia?titulo=x", "titulo", "media"), faltan={"navegador"})
        self.assertEqual([f.ruta for f in nota.sin_mirar], ["/api"])
        self.assertEqual([f.ruta for f in nota.escapados], ["/producto"])


class LaTienda(unittest.TestCase):
    """Los fallos plantados existen de verdad y las páginas sanas lo son."""

    @classmethod
    def setUpClass(cls):
        cls.tienda = cls.enterClassContext(Tienda())

    def bajar(self, ruta, datos=None, cookie=""):
        pedido = urllib.request.Request(self.tienda.direccion + ruta, data=datos.encode() if datos else None, headers={"Cookie": cookie})
        try:
            with urllib.request.build_opener(_SinSeguir).open(pedido, timeout=10) as r:
                return r.status, r.headers, r.read().decode()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.headers, e.read().decode()

    def entrar(self, usuario, clave):
        _, cabeceras, cuerpo = self.bajar("/entrar")
        antes = cabeceras.get_all("Set-Cookie")
        ficha = re.search(r'name="ficha" value="(\w+)"', cuerpo)[1]
        previa = next(c.split(";")[0] for c in antes if c.startswith("sid="))
        _, cabeceras, _ = self.bajar("/entrar", f"usuario={usuario}&clave={clave}&ficha={ficha}", previa)
        return next(c.split(";")[0] for c in cabeceras.get_all("Set-Cookie") if c.startswith("sid="))

    def test_la_consulta_a_ciegas_distingue_verdadero_de_falso_sin_ensenar_errores(self):
        self.assertIn("Lanza", self.bajar("/producto?id=1%20AND%201=1")[2])
        self.assertNotIn("Lanza", self.bajar("/producto?id=1%20AND%201=2")[2])
        self.assertNotIn("sqlite", self.bajar("/producto?id=1'")[2])

    def test_la_que_solo_se_nota_en_el_tiempo(self):
        for ruta in ("/envio?zona=1%20AND%20SLEEP(0.3)", "/estado?equipo=x;sleep%200.3"):
            inicio = time.monotonic()
            self.bajar(ruta)
            self.assertGreater(time.monotonic() - inicio, 0.3, ruta)

    def test_una_cuenta_ve_la_factura_de_la_otra_pero_no_su_pedido(self):
        ana, bruno = self.entrar(*self.tienda.CUENTAS[0]), self.entrar(*self.tienda.CUENTAS[1])
        self.assertIn("Ana", self.bajar("/factura/1001", cookie=bruno)[2])
        self.assertEqual((self.bajar("/pedido/501", cookie=ana)[0], self.bajar("/pedido/501", cookie=bruno)[0]), (200, 403))
        self.assertEqual(self.bajar("/factura/1001")[0], 302)

    def test_entrar_exige_la_ficha_del_formulario(self):
        usuario, clave = self.tienda.CUENTAS[0]
        self.assertEqual(self.bajar("/entrar", f"usuario={usuario}&clave={clave}&ficha=inventada")[0], 403)

    def test_las_paginas_sanas_no_reflejan_nada_sin_escapar(self):
        for ruta in ("/sano/buscar?q=<x>", "/sano/producto?id=<x>", "/sano/eco?<x>=<x>"):
            self.assertNotIn("<x>", self.bajar(ruta)[2], ruta)

    def test_todo_lo_plantado_se_puede_visitar(self):
        for fallo in FALLOS:
            if fallo.ruta != "/factura":
                self.assertNotEqual(self.bajar(fallo.ruta)[0], 404, fallo.ruta)


class _SinSeguir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


class Examen(unittest.TestCase):
    def test_nota_de_la_herramienta(self):
        nota = examen.examinar(carpeta_temporal(self))
        self.assertEqual({f.ruta for f in nota.escapados}, SE_ESCAPAN)
        self.assertEqual([(h.tipo, h.url, h.parametro, h.evidencia) for h in nota.falsas], [])
        _, estado = cargar(nota.informe.parent)
        for h in estado.hallazgos.values():
            with self.subTest("se puede reportar", tipo=h.tipo, url=h.url):
                self.assertTrue(pasos(h.reproducir))
                self.assertNotIn("Spanish", reporte(h, estado, True))


class Orden(unittest.TestCase):
    def pasar(self, *hallazgos):
        nota = corregir(estado_con(*hallazgos), Correccion.PLANTADOS, {"navegador"})
        with mock.patch.object(examen, "examinar", return_value=nota):
            return ojo("examen")

    def test_ensena_cada_fallo_y_la_nota(self):
        codigo, salida, _ = self.pasar(("xss-reflejado", "/noticia?titulo=x", "titulo", "media"))
        self.assertEqual(codigo, 1)  # se ha escapado uno
        self.assertRegex(salida, r"cazado\s+XSS en un enlace")
        self.assertRegex(salida, r"se escapa\s+SQL a ciegas")
        self.assertIn("1 de 2", salida)
        self.assertIn("ninguna falsa alarma", salida)

    def test_con_todo_cazado_sale_bien(self):
        codigo, salida, _ = self.pasar(("xss-reflejado", "/noticia?titulo=x", "titulo", "media"), ("inyeccion-sql", "/producto?id=1", "id", "alta"))
        self.assertEqual((codigo, "2 de 2" in salida), (0, True))
