import json
import socket
import threading
import time
import unittest

from ojodedios.fuentes import FUENTES, Descargador, ErrorFuente, recolectar
from ojodedios.ritmo import Cancelado

# Recortes de respuestas reales para example.com (diciembre de 2026).
CRTSH = json.dumps([
    {"issuer_ca_id": 413868, "common_name": "example.com", "name_value": "*.example.com\nexample.com", "id": 29581274041},
    {"issuer_ca_id": 1, "common_name": "dev.example.com", "name_value": "dev.example.com\nadmin@example.com", "id": 2}])
CERTSPOTTER = json.dumps([{"id": "17893124858", "dns_names": ["emudhra-lab.example.com", "*.wild.example.com"], "not_before": "2026-10-20T20:27:24Z"}])
RAPIDDNS = '<tr><th scope="row ">1</th><td>20mail2.example.com</td><td>1.2.3.4</td></tr><tr><td>www.example.com</td></tr><td>otra.org</td>'
URLSCAN = json.dumps({"total": 10000, "has_more": True, "results": [
    {"task": {"url": "https://a.example.com/x?y=1", "domain": "a.example.com"}, "page": {"url": "https://a.example.com/fin", "domain": "a.example.com"}},
    {"task": {"url": "https://rollcall.com/", "domain": "rollcall.com"}, "page": {"url": "https://rollcall.com/", "domain": "rollcall.com"}}]})
WAYBACK = json.dumps([["original"], ["http://example.com:80/viejo.php?id=3"], ["https://www.example.com/"]])
CC_INDICES = json.dumps([{"id": "CC-MAIN-2026-51", "cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026-51-index"}])
CC_LINEAS = '{"url": "https://example.com/a"}\n{"url": "https://b.example.com/c?d=e"}\n'


def bajar(respuestas):
    def funcion(url):
        for fragmento, contenido in respuestas.items():
            if fragmento in url:
                if isinstance(contenido, Exception):
                    raise contenido
                return contenido
        raise ErrorFuente("HTTP 500")
    return funcion


class Analizadores(unittest.TestCase):
    def comprobar(self, fuente, respuestas, nombres, urls=()):
        n, u = FUENTES[fuente]("example.com", bajar(respuestas))
        self.assertEqual((set(n), set(u)), (set(nombres), set(urls)))

    def test_crtsh_quita_comodines_y_correos(self):
        self.comprobar("crt.sh", {"crt.sh": CRTSH}, {"example.com", "dev.example.com"})

    def test_certspotter(self):
        self.comprobar("certspotter", {"certspotter": CERTSPOTTER}, {"emudhra-lab.example.com", "wild.example.com"})

    def test_hackertarget(self):
        self.comprobar("hackertarget", {"hackertarget": "example.com,172.66.147.243\nwww.example.com,104.20.23.154\n"},
                       {"example.com", "www.example.com"})

    def test_hackertarget_sin_cuota_es_un_fallo_y_no_cero_resultados(self):
        with self.assertRaisesRegex(ErrorFuente, "API count exceeded"):
            FUENTES["hackertarget"]("example.com", bajar({"hackertarget": "API count exceeded - Increase Quota with Membership"}))

    def test_rapiddns_ignora_otros_dominios(self):
        self.comprobar("rapiddns", {"rapiddns": RAPIDDNS}, {"20mail2.example.com", "www.example.com"})

    def test_urlscan_ignora_paginas_que_solo_mencionan_el_dominio(self):
        self.comprobar("urlscan", {"urlscan": URLSCAN}, {"a.example.com"},
                       {"https://a.example.com/x?y=1", "https://a.example.com/fin"})

    def test_listas_json(self):
        lista = '["0.example.com","x.otra.org"]'
        self.comprobar("anubis", {"anubisdb": lista}, {"0.example.com"})
        self.comprobar("subdomain.center", {"subdomain.center": lista}, {"0.example.com"})

    def test_wayback(self):
        self.comprobar("wayback", {"web.archive.org": WAYBACK}, {"example.com", "www.example.com"},
                       {"http://example.com:80/viejo.php?id=3", "https://www.example.com/"})

    def test_commoncrawl(self):
        self.comprobar("commoncrawl", {"collinfo": CC_INDICES, "2026-51-index": CC_LINEAS}, {"example.com", "b.example.com"},
                       {"https://example.com/a", "https://b.example.com/c?d=e"})

    def test_commoncrawl_sin_capturas_no_es_un_fallo(self):
        self.comprobar("commoncrawl", {"collinfo": CC_INDICES, "2026-51-index": '{"message": "No Captures found for: *.example.com"}'}, set())


class Descarga(unittest.TestCase):
    def test_parar_no_espera_a_una_fuente_que_no_contesta(self):
        muda = socket.create_server(("127.0.0.1", 0))  # acepta la conexión y se calla
        self.addCleanup(muda.close)
        parar = threading.Event()
        threading.Timer(0.2, parar.set).start()
        inicio = time.monotonic()
        with self.assertRaises(Cancelado):
            Descargador(cancelado=parar)(f"http://127.0.0.1:{muda.getsockname()[1]}/")
        self.assertLess(time.monotonic() - inicio, 2)

    def test_una_fuente_que_tarda_demasiado_es_un_fallo_suyo(self):
        muda = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(muda.close)
        with self.assertRaisesRegex(ErrorFuente, "timed out"):
            Descargador(tiempo=0.2, intentos=1)(f"http://127.0.0.1:{muda.getsockname()[1]}/")


class Recolectar(unittest.TestCase):
    def test_una_fuente_rota_no_estropea_las_demas(self):
        resultado = recolectar("example.com", bajar({"crt.sh": CRTSH, "certspotter": "<html>mantenimiento</html>"}),
                               ["crt.sh", "certspotter", "anubis"])
        self.assertEqual(set(resultado["crt.sh"].nombres), {"example.com", "dev.example.com"})
        self.assertEqual(resultado["crt.sh"].error, "")
        self.assertIn("inesperada", resultado["certspotter"].error)
        self.assertIn("HTTP 500", resultado["anubis"].error)

    def test_cuenta_por_donde_va_aunque_la_primera_tarde(self):
        vistas, siguiente = [], threading.Event()

        def bajar(url, *_, **__):
            if "crt.sh" in url:
                siguiente.wait(5)  # no contesta hasta que se haya contado la otra
            raise ErrorFuente("HTTP 500")

        def contar(hechas, total):
            vistas.append((hechas, total))
            if hechas == 1:
                siguiente.set()
        resultado = recolectar("example.com", bajar, ["crt.sh", "anubis"], contar)
        self.assertEqual(vistas, [(0, 2), (1, 2), (2, 2)])
        self.assertTrue(siguiente.is_set())
        self.assertEqual(list(resultado), ["crt.sh", "anubis"])


if __name__ == "__main__":
    unittest.main()
