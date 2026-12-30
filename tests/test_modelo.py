import os
import shlex
import stat
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from ojodedios.modelo import Estado, Hallazgo, enmascarar, escribir_privado, limpiar, orden_curl
from tests.laboratorio import carpeta_temporal


def hallazgo(**datos):
    base = {"tipo": "xss-reflejado", "titulo": "XSS", "severidad": "alta", "confianza": "probable",
            "activo": "https://ojo.test", "url": "https://ojo.test/buscar?q=1", "parametro": "q"}
    return Hallazgo(**{**base, **datos})


class Escribir(unittest.TestCase):
    def test_dos_a_la_vez_no_se_pisan(self):
        """En la ventana, marcar dos fallos seguidos rehace el informe dos veces a la vez."""
        carpeta, textos = carpeta_temporal(self), [letra * 200_000 for letra in "abcdefgh"]
        with ThreadPoolExecutor(8) as hilos:
            for _ in range(5):
                list(hilos.map(lambda t: escribir_privado(carpeta / "x.txt", t), textos))
                self.assertIn((carpeta / "x.txt").read_text(), textos)
        self.assertEqual([f.name for f in carpeta.iterdir()], ["x.txt"])
        self.assertEqual(stat.S_IMODE((carpeta / "x.txt").stat().st_mode), 0o600)

    def test_si_no_se_puede_no_deja_nada_a_medias(self):
        carpeta = carpeta_temporal(self)
        (carpeta / "x.txt").write_text("lo de antes")
        with mock.patch.object(os, "replace", side_effect=OSError("disco lleno")), self.assertRaises(OSError):
            escribir_privado(carpeta / "x.txt", "lo nuevo")
        self.assertEqual([(f.name, f.read_text()) for f in carpeta.iterdir()], [("x.txt", "lo de antes")])


class Hallazgos(unittest.TestCase):
    def test_el_identificador_no_depende_del_valor_de_los_parametros(self):
        self.assertEqual(hallazgo().id, hallazgo(url="https://ojo.test/buscar?q=otro").id)

    def test_un_fallo_en_la_ruta_es_el_mismo_con_otro_numero(self):
        en_la_ruta = [hallazgo(url=f"https://ojo.test/libro/{n}", parametro="/libro/{aquí}").id for n in (3, 9)]
        self.assertEqual(*en_la_ruta)
        self.assertNotIn(hallazgo(url="https://ojo.test/libro/3", parametro="id").id, en_la_ruta)

    def test_el_identificador_distingue_parametro_ruta_y_tipo(self):
        distintos = {hallazgo().id, hallazgo(parametro="r").id, hallazgo(url="https://ojo.test/otra").id,
                     hallazgo(tipo="cors").id, hallazgo(activo="https://b.ojo.test").id}
        self.assertEqual(len(distintos), 5)

    def test_repetido_conserva_la_mayor_confianza(self):
        e = Estado("Acme")
        self.assertTrue(e.agregar(hallazgo(confianza="revisar")))
        self.assertFalse(e.agregar(hallazgo(confianza="confirmada")))
        self.assertFalse(e.agregar(hallazgo(confianza="probable")))
        self.assertEqual([h.confianza for h in e.ordenados()], ["confirmada"])

    def test_ordena_por_severidad_y_luego_por_confianza(self):
        e = Estado("Acme")
        e.agregar(hallazgo(tipo="a", severidad="baja", confianza="confirmada"))
        e.agregar(hallazgo(tipo="b", severidad="critica", confianza="revisar"))
        e.agregar(hallazgo(tipo="c", severidad="critica", confianza="confirmada"))
        self.assertEqual([h.tipo for h in e.ordenados()], ["c", "b", "a"])


class Persistencia(unittest.TestCase):
    def test_guardar_y_cargar_conserva_todo(self):
        ruta = carpeta_temporal(self) / "estado.json"
        e = Estado("Acme")
        e.subdominios["a.ojo.test"] = {"fuentes": ["crt.sh"], "ips": ["1.2.3.4"]}
        e.agregar(hallazgo(referencias=["https://x.test"]))
        e.guardar(ruta)
        otro = Estado.cargar(ruta)
        self.assertEqual(otro.subdominios, e.subdominios)
        self.assertEqual(otro.ordenados(), e.ordenados())

    def test_solo_el_usuario_puede_leer_el_estado(self):
        ruta = carpeta_temporal(self) / "estado.json"
        Estado("Acme").guardar(ruta)
        self.assertEqual(stat.S_IMODE(ruta.stat().st_mode), 0o600)

    def test_marca_lo_nuevo_respecto_al_escaneo_anterior(self):
        antes, ahora = Estado("Acme"), Estado("Acme")
        antes.subdominios = {"a.ojo.test": {}}
        antes.webs = {"https://a.ojo.test": {}}
        antes.agregar(hallazgo())
        ahora.subdominios = {"a.ojo.test": {}, "b.ojo.test": {}}
        ahora.webs = {"https://a.ojo.test": {}, "https://b.ojo.test": {}}
        ahora.agregar(hallazgo())
        ahora.agregar(hallazgo(tipo="cors"))
        ahora.comparar(antes)
        self.assertEqual([n for n, d in ahora.subdominios.items() if d.get("nuevo")], ["b.ojo.test"])
        self.assertEqual([n for n, d in ahora.webs.items() if d.get("nuevo")], ["https://b.ojo.test"])
        self.assertEqual([h.tipo for h in ahora.ordenados() if h.nuevo], ["cors"])


class TextoAjeno(unittest.TestCase):
    """Todo lo que devuelve un objetivo puede ser malicioso para quien lo lee."""

    def test_limpiar_quita_secuencias_de_terminal_y_controles_bidi(self):
        self.assertEqual(limpiar("a\x1b[31mrojo\x1b]0;x\x07\r\nb\u202ec\x9b2J"), "a[31mrojo]0;x bc2J")

    def test_limpiar_recorta(self):
        self.assertEqual(limpiar("x" * 50, 10), "x" * 9 + "…")

    def test_la_orden_curl_no_deja_que_curl_arregle_la_ruta(self):
        self.assertIn("--path-as-is", orden_curl("https://ojo.test/./admin"))
        self.assertIn("--path-as-is", orden_curl("https://ojo.test/ver/../../etc/passwd"))
        self.assertNotIn("--path-as-is", orden_curl("https://ojo.test/v1.0/a.b?x=/../"))

    def test_la_orden_curl_no_ejecuta_nada_de_la_url(self):
        url = "https://ojo.test/?q='$(touch /tmp/x)`id`;ls"
        orden = orden_curl(url, metodo="POST", cabeceras={"Origin": "https://a'b"}, cuerpo='{"a":1}')
        self.assertEqual(shlex.split(orden), ["curl", "-sk", "-i", "-X", "POST", "-H", "Origin: https://a'b",
                                              "--data-raw", '{"a":1}', url])

    def test_enmascarar_no_revela_el_secreto(self):
        visible = enmascarar("AKIAIOSFODNN7EXAMPLE")
        self.assertTrue(visible.startswith("AKIA"))
        self.assertNotIn("IOSFODNN7", visible)
        self.assertNotIn("abc", enmascarar("abcdef"))


if __name__ == "__main__":
    unittest.main()
