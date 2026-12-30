"""Pruebas de los fallos corregidos y las nuevas integraciones: exportar, grafo, importar, webhook, compat y red."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from ojodedios import alcance, comparacion, importar, vigilar
from ojodedios.informe import exportar, grafo
from ojodedios.modelo import Estado, Hallazgo
from ojodedios.oraculo import motores
from ojodedios.red import Cliente
from ojodedios.sesion import Sesion


def _estado_demo() -> Estado:
    e = Estado(programa="Demo", inicio="2026-12-30T12:00:00", fin="2026-12-30T12:05:00")
    e.subdominios["api.demo.test"] = {"ips": ["203.0.113.10"]}
    e.ips["203.0.113.10"] = {"puertos": {"443": {"servicio": "https", "version": "nginx"}}}
    e.webs["https://api.demo.test"] = {"host": "api.demo.test", "tecnologias": [{"nombre": "nginx"}]}
    h1 = Hallazgo("sql-inyeccion", "Inyección SQL", "critica", "confirmada", "https://api.demo.test", url="https://api.demo.test/v1/items", parametro="id", evidencia="=cmd|calc", remedio="Parametrizar.")
    h2 = Hallazgo("cabecera-falta", "Falta CSP", "baja", "confirmada", "https://api.demo.test", url="https://api.demo.test/")
    e.hallazgos[h1.id] = h1
    e.hallazgos[h2.id] = h2
    return e


class FallosCorregidos(unittest.TestCase):
    def test_ritmo_rechaza_nan_e_inf(self):
        for malo in ("nan", "inf", "-inf", "NaN"):
            with self.subTest(malo), self.assertRaises(alcance.ErrorAlcance):
                alcance.Alcance.de_texto(f"@autorizacion: propio\n@ritmo: {malo}\ndemo.test\n")

    def test_cliente_sesion_aislada_por_hilo(self):
        a = alcance.Alcance.de_texto("@autorizacion: propio\n127.0.0.1\n")
        cli = Cliente(a, lambda h: ["127.0.0.1"])
        s1, s2 = Sesion("A"), Sesion("B")
        barrera = threading.Barrier(2)
        vistos = {}

        def tarea(nombre, sesion):
            with cli.como(sesion):
                barrera.wait(timeout=3)
                vistos[nombre] = cli.sesion

        t1 = threading.Thread(target=tarea, args=("uno", s1))
        t2 = threading.Thread(target=tarea, args=("dos", s2))
        t1.start(); t2.start(); t1.join(3); t2.join(3)
        self.assertIs(vistos["uno"], s1)
        self.assertIs(vistos["dos"], s2)
        self.assertIsNone(cli.sesion)

    def test_ollama_comprueba_estado_http(self):
        class Manejador(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200); self.end_headers()
                self.wfile.write(json.dumps({"models": [{"name": "m1"}]}).encode())

            def do_POST(self):
                self.send_response(500); self.end_headers()
                self.wfile.write(b"boom")

            def log_message(self, *_):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Manejador)
        t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
        try:
            with mock.patch.object(motores, "OLLAMA", ("127.0.0.1", srv.server_address[1])):
                with self.assertRaisesRegex(motores.ErrorOraculo, "HTTP 500"):
                    list(motores._ollama("sys", "datos", ["hola"], "", threading.Event()))
        finally:
            srv.shutdown(); srv.server_close()

    def test_compat_stream_openai_compatible(self):
        class Manejador(BaseHTTPRequestHandler):
            def do_POST(self):
                assert self.path == "/v1/chat/completions"
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                for texto in ("Hola ", "mundo"):
                    self.wfile.write(f"data: {json.dumps({'choices': [{'delta': {'content': texto}}]})}\n\n".encode())
                self.wfile.write(b"data: [DONE]\n\n")

            def log_message(self, *_):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Manejador)
        t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
        try:
            env = {"EYEOFGOD_IA_URL": f"http://127.0.0.1:{srv.server_address[1]}/v1", "EYEOFGOD_IA_MODELO": "local-test"}
            with mock.patch.dict(os.environ, env, clear=False):
                salida = "".join(motores._compat("sys", "datos", ["hola"], "", threading.Event()))
                self.assertEqual(salida, "Hola mundo")
        finally:
            srv.shutdown(); srv.server_close()


class NuevasFunciones(unittest.TestCase):
    def test_exportar_sarif_json_csv(self):
        e = _estado_demo()
        sarif = json.loads(exportar.exportar(e, "sarif"))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 2)
        js = json.loads(exportar.exportar(e, "json"))
        self.assertEqual(js["resumen"]["total_hallazgos"], 2)
        csv_txt = exportar.exportar(e, "csv")
        self.assertIn("'=cmd|calc", csv_txt)  # neutraliza fórmulas CSV

    def test_grafo_genera_html_y_ruta_critica(self):
        e = _estado_demo()
        datos = grafo.datos_grafo(e)
        self.assertTrue(datos["ruta_critica"])
        self.assertEqual(datos["ruta_critica"][0], "prog")
        html = grafo.renderizar_html(e)
        self.assertIn("<svg id=\"lienzo\"", html)
        self.assertIn("api.demo.test", html)

    def test_importar_openapi_y_postman(self):
        with tempfile.TemporaryDirectory() as tmp:
            p_oa = Path(tmp) / "openapi.json"
            p_oa.write_text(json.dumps({
                "openapi": "3.0.0",
                "servers": [{"url": "https://api.acme.test"}],
                "paths": {"/users": {"get": {"parameters": [{"name": "limit"}]}}},
            }))
            res_oa = importar.importar_fichero(p_oa)
            self.assertEqual(res_oa.tipo, "openapi")
            self.assertEqual(res_oa.hosts, ("api.acme.test",))
            self.assertEqual(res_oa.rutas[0].parametros, ("limit",))

            p_pm = Path(tmp) / "postman.json"
            p_pm.write_text(json.dumps({
                "info": {"schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
                "item": [{"request": {"method": "POST", "url": {"raw": "https://app.acme.test/login?next=/", "query": [{"key": "next"}]}}}],
            }))
            res_pm = importar.importar_fichero(p_pm)
            self.assertEqual(res_pm.tipo, "postman")
            self.assertEqual(res_pm.hosts, ("app.acme.test",))
            self.assertEqual(res_pm.rutas[0].metodo, "POST")

    def test_comparar_fotos_detecta_cambios(self):
        with tempfile.TemporaryDirectory() as tmp:
            d1, d2 = Path(tmp) / "a", Path(tmp) / "b"
            (d1 / "fotos").mkdir(parents=True); (d2 / "fotos").mkdir(parents=True)
            (d1 / "fotos" / "igual.png").write_bytes(b"111")
            (d2 / "fotos" / "igual.png").write_bytes(b"111")
            (d1 / "fotos" / "cambio.png").write_bytes(b"old")
            (d2 / "fotos" / "cambio.png").write_bytes(b"new")
            (d1 / "fotos" / "quitada.png").write_bytes(b"q")
            (d2 / "fotos" / "nueva.png").write_bytes(b"n")
            self.assertEqual(comparacion.comparar_fotos(d1, d2), (["nueva.png"], ["quitada.png"], ["cambio.png"]))

    def test_enviar_webhook_local(self):
        recibido = []

        class Manejador(BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                recibido.append(json.loads(self.rfile.read(n)))
                self.send_response(204); self.end_headers()

            def log_message(self, *_):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Manejador)
        t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
        try:
            ok = vigilar.enviar_webhook(f"http://127.0.0.1:{srv.server_address[1]}/hook", "Eye", "Alerta crítica")
            self.assertTrue(ok)
            self.assertEqual(recibido[0]["title"], "Eye")
        finally:
            srv.shutdown(); srv.server_close()


if __name__ == "__main__":
    unittest.main()
