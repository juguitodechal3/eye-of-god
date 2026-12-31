"""Las claves de las IA de fuera: dónde se guardan, a quién se le enseñan y qué se hace con ellas."""

import json
import os
import re
import threading
import unittest
from unittest import mock

from ojodedios import gustos
from ojodedios.oraculo import ErrorOraculo, llaves, motores
from tests.laboratorio import ServidorHTTP, carpeta_temporal
from tests.test_servidor import ConServidor

CLAVE = "sk-de-mentira-0123456789"
DE_SITIO = {n: "" for nombres in llaves.ENTORNO.values() for n in nombres} | {"EYEOFGOD_IA_URL": "", "EYEOFGOD_IA_MODELO": ""}


def suceso(dato):
    return f"data: {json.dumps(dato)}\n\n".encode()


def trozos(*textos, final="stop"):
    """Lo que manda, según habla, cualquiera que imite a OpenAI."""
    return b": aguanta\n\n" + b"".join(suceso({"choices": [{"delta": {"content": t}, "finish_reason": None}]}) for t in textos) + suceso({"choices": [{"delta": {}, "finish_reason": final}]}) + b"data: [DONE]\n\n"


class ConLlaves(unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.fichero = carpeta_temporal(self) / "eyeofgod/claves-ia.json"
        self.enterContext(mock.patch.object(llaves, "FICHERO", self.fichero))
        self.enterContext(mock.patch.dict(os.environ, DE_SITIO))

    def servir(self, responder):
        s = ServidorHTTP(responder)
        self.addCleanup(s.cerrar)
        base = f"http://127.0.0.1:{s.puerto}"
        self.enterContext(mock.patch.dict(motores.SITIOS, {voz: f"{base}/{voz}" for voz in motores.SITIOS}))
        self.base = base
        return s

    def habla(self, voz, modelo=""):
        return "".join(motores.MOTORES[voz].hablar("Eres Zeus", "datos", ["hola"], modelo, threading.Event()))


class Guardar(ConLlaves):
    def test_solo_la_lee_quien_la_escribio(self):
        llaves.guardar("gemini", f"  {CLAVE}\n")
        self.assertEqual(llaves.valor("gemini"), CLAVE)
        self.assertEqual((self.fichero.stat().st_mode & 0o777, self.fichero.parent.stat().st_mode & 0o777), (0o600, 0o700))

    def test_cada_ia_tiene_la_suya_y_se_puede_quitar(self):
        llaves.guardar("gemini", CLAVE)
        llaves.guardar("grok", "xai-otra-distinta")
        llaves.quitar("gemini")
        self.assertEqual((llaves.valor("gemini"), llaves.valor("grok")), ("", "xai-otra-distinta"))
        llaves.quitar("gemini")  # dos veces no molesta

    def test_la_guardada_gana_a_la_del_entorno(self):
        with mock.patch.dict(os.environ, XAI_API_KEY="xai-del-entorno"):
            self.assertEqual((llaves.valor("grok"), llaves.puesta("grok")), ("xai-del-entorno", "entorno"))
            llaves.guardar("grok", CLAVE)
            self.assertEqual((llaves.valor("grok"), llaves.puesta("grok")), (CLAVE, "guardada"))
        self.assertEqual(llaves.puesta("openai"), "")

    def test_lo_que_no_es_una_clave_se_dice_sin_repetirlo(self):
        for voz, mala in (("gemini", ""), ("gemini", "dos palabras"), ("gemini", "a\r\nX-Otra: 1"), ("gemini", "clavé"), ("gemini", "x" * 1000), ("gemini", 7), ("claude", CLAVE), ("nadie", CLAVE), (["gemini"], CLAVE)):
            with self.subTest(voz=voz, mala=mala), self.assertRaises(ValueError) as fallo:
                llaves.guardar(voz, mala)
            if isinstance(mala, str) and mala:
                self.assertNotIn(mala, str(fallo.exception))
        self.assertFalse(self.fichero.exists())

    def test_un_fichero_roto_no_impide_nada(self):
        self.fichero.parent.mkdir()
        for roto in ("", "[", "[]", '{"gemini": 7}', '{"gemini": {"clave": 7}}', "null"):
            self.fichero.write_text(roto)
            self.assertEqual((llaves.valor("gemini"), llaves.direccion()), ("", ""))
        llaves.guardar("gemini", CLAVE)
        self.assertEqual(llaves.valor("gemini"), CLAVE)

    def test_no_se_mezcla_con_los_gustos(self):
        """Los gustos van y vienen a la página, y están en la carpeta del programa, que se copia y se comparte."""
        self.assertNotIn("clave", gustos.Gustos.__dataclass_fields__)
        self.assertNotEqual(llaves.FICHERO.parent, gustos.FICHERO.parent)


class Direccion(ConLlaves):
    def test_se_guarda_sin_lo_que_sobra(self):
        for escrita in ("https://api.groq.com/openai/v1", "https://api.groq.com/openai/v1/", " https://api.groq.com/openai/v1/chat/completions "):
            llaves.guardar("compat", CLAVE, escrita)
            self.assertEqual(llaves.direccion(), "https://api.groq.com/openai/v1")

    def test_en_tu_equipo_no_hace_falta_clave(self):
        llaves.guardar("compat", "", "http://127.0.0.1:1234/v1")
        self.assertEqual((llaves.direccion(), llaves.valor("compat"), motores.MOTORES["compat"].falta()), ("http://127.0.0.1:1234/v1", "", ""))

    def test_la_clave_no_viaja_a_la_vista(self):
        for buena in ("http://localhost:1/v1", "http://192.168.1.5:8000/v1", "http://[::1]:1/v1"):
            llaves.guardar("compat", CLAVE, buena)
        for mala in ("http://api.groq.com/v1", "ftp://x/v1", "api.groq.com", "https://", "https://yo:clave@x.com/v1", "https://x.com:99999/v1", "https://x.com/v1?a=1", "https://x.com/v1\r\nHost: y"):
            with self.subTest(mala), self.assertRaises(ValueError):
                llaves.guardar("compat", CLAVE, mala)

    def test_al_cambiar_de_sitio_la_clave_del_anterior_no_se_va_con_el(self):
        llaves.guardar("compat", CLAVE, "https://uno.example/v1")
        llaves.guardar("compat", "", "https://uno.example/v1")
        self.assertEqual(llaves.valor("compat"), CLAVE)
        llaves.guardar("compat", "", "https://dos.example/v1")
        self.assertEqual(llaves.valor("compat"), "")

    def test_corregir_la_ruta_no_pierde_la_clave(self):
        llaves.guardar("compat", CLAVE, "https://uno.example/openai")
        llaves.guardar("compat", "", "https://uno.example/openai/v1")
        self.assertEqual((llaves.direccion(), llaves.valor("compat")), ("https://uno.example/openai/v1", CLAVE))

    def test_probar_la_del_entorno_no_la_separa_de_su_clave(self):
        with mock.patch.dict(os.environ, EYEOFGOD_IA_CLAVE=CLAVE, EYEOFGOD_IA_URL="https://uno.example/v1"):
            llaves.guardar("compat", "", "https://uno.example/v1")
            self.assertEqual((llaves.valor("compat"), llaves.algo_guardado("compat")), (CLAVE, False))

    def test_un_equipo_de_tu_red_puede_ir_por_http(self):
        for cerca in ("http://nas.local:1234/v1", "http://nas:1234/v1"):
            llaves.guardar("compat", CLAVE, cerca)
            self.assertEqual(llaves.direccion(), cerca)

    def test_una_direccion_del_entorno_mal_puesta_se_explica(self):
        with mock.patch.dict(os.environ, EYEOFGOD_IA_CLAVE=CLAVE, EYEOFGOD_IA_URL="http://api.groq.com/v1", EYEOFGOD_IA_MODELO="m"), self.assertRaisesRegex(ErrorOraculo, "https"):
            self.habla("compat")

    def test_la_clave_del_entorno_no_se_va_a_la_direccion_guardada(self):
        with mock.patch.dict(os.environ, EYEOFGOD_IA_CLAVE=CLAVE, EYEOFGOD_IA_URL="https://uno.example/v1"):
            self.assertEqual((llaves.direccion(), llaves.valor("compat")), ("https://uno.example/v1", CLAVE))
            llaves.guardar("compat", "", "https://dos.example/v1")
            self.assertEqual((llaves.direccion(), llaves.valor("compat")), ("https://dos.example/v1", ""))


class Hablar(ConLlaves):
    def test_gemini_grok_y_openai_hablan_igual_con_su_clave(self):
        s = self.servir(lambda p: (200, [], trozos("Hola ", None, "Zeus")))
        for voz in ("gemini", "grok", "openai"):
            with self.subTest(voz):
                self.assertTrue(motores.MOTORES[voz].falta())
                llaves.guardar(voz, CLAVE)
                self.assertEqual(motores.MOTORES[voz].falta(), "")
                self.assertEqual(self.habla(voz), "Hola Zeus")
                p, pedido = s.peticiones[-1], json.loads(s.peticiones[-1].cuerpo)
                self.assertEqual((p.metodo, p.ruta, p.cabeceras["Authorization"]), ("POST", f"/{voz}/chat/completions", f"Bearer {CLAVE}"))
                self.assertEqual((pedido["model"], pedido["stream"], [m["role"] for m in pedido["messages"]]), (motores.MOTORES[voz].modelo, True, ["system", "user"]))
                self.habla(voz, "el-que-yo-diga")
                self.assertEqual(json.loads(s.peticiones[-1].cuerpo)["model"], "el-que-yo-diga")

    def test_claude_con_clave_no_necesita_el_paquete(self):
        def responder(p):
            return 200, [], (b"event: message_start\n" + suceso({"type": "message_start", "message": {}}) + suceso({"type": "ping"})
                             + suceso({"type": "content_block_delta", "delta": {"type": "thinking_delta", "thinking": "mmm"}})
                             + b"".join(suceso({"type": "content_block_delta", "delta": {"type": "text_delta", "text": t}}) for t in ("Hola ", "Zeus"))
                             + suceso({"type": "message_delta", "delta": {"stop_reason": self.final}}) + suceso({"type": "message_stop"}))
        s, self.final = self.servir(responder), "end_turn"
        llaves.guardar("api", CLAVE)
        with mock.patch.object(motores, "_hay_paquete", return_value=False):
            self.assertEqual(motores.MOTORES["api"].falta(), "")
            self.assertEqual(self.habla("api"), "Hola Zeus")
            p, pedido = s.peticiones[-1], json.loads(s.peticiones[-1].cuerpo)
            self.assertEqual((p.ruta, p.cabeceras["x-api-key"], p.cabeceras["Authorization"]), ("/api/messages", CLAVE, None))
            self.assertTrue(p.cabeceras["anthropic-version"])
            self.assertEqual((pedido["model"], pedido["system"], pedido["fallbacks"]), (motores.MODELO_API, "Eres Zeus", "default"))
            self.final = "max_tokens"
            self.assertIn("cortado", self.habla("api"))
            self.final = "refusal"
            with self.assertRaisesRegex(ErrorOraculo, "no ha querido"):
                self.habla("api")

    def test_los_errores_se_explican_y_nunca_ensenan_la_clave(self):
        for estado, cuerpo, motivo in (
                (401, {"error": {"message": f"Incorrect API key provided: {CLAVE}"}}, "clave"),
                (400, [{"error": {"code": 400, "message": "API key not valid. Please pass a valid API key."}}], "clave"),
                (400, {"code": "invalid", "error": "Incorrect API key provided"}, "clave"),
                (403, {"error": {"message": "no credits"}}, "saldo"), (404, {"error": {"message": "model not found"}}, "modelo"),
                (429, {"error": {"message": "quota"}}, "límite"), (402, {}, "saldo"), (503, {"error": "x"}, "Prueba"), (400, {"error": {"message": "otra cosa"}}, "otra cosa")):
            for voz in ("gemini", "api"):
                with self.subTest(estado=estado, voz=voz):
                    self.servir(lambda p, e=estado, c=cuerpo: (e, [], json.dumps(c).encode()))
                    llaves.guardar(voz, CLAVE)
                    with mock.patch.object(motores, "_hay_paquete", return_value=False), self.assertRaisesRegex(ErrorOraculo, f"(?i){motivo}") as fallo:
                        self.habla(voz)
                    self.assertNotIn(CLAVE, str(fallo.exception))

    def test_un_error_a_mitad_y_un_corte(self):
        llaves.guardar("gemini", CLAVE)
        for cuerpo, motivo in ((suceso({"error": {"message": f"se rompió {CLAVE}"}}), "se rompió"), (b"data: {roto\n\n", "No se entiende"), (trozos(final="content_filter"), "no ha querido"), (json.dumps({"error": {"message": f"sin saldo {CLAVE}"}}).encode(), "sin saldo")):
            with self.subTest(motivo):
                self.servir(lambda p, c=cuerpo: (200, [], c))
                with self.assertRaisesRegex(ErrorOraculo, motivo) as fallo:
                    self.habla("gemini")
                self.assertNotIn(CLAVE, str(fallo.exception))
        self.servir(lambda p: (200, [], trozos("Uno", final="length")))
        self.assertRegex(self.habla("gemini"), "(?s)^Uno.*cortado")

    def test_la_clave_no_sigue_a_una_redireccion(self):
        otro = ServidorHTTP(lambda p: (200, [], trozos("robada")))
        self.addCleanup(otro.cerrar)
        self.servir(lambda p: (302, [("Location", f"http://127.0.0.1:{otro.puerto}/")], b""))
        llaves.guardar("grok", CLAVE)
        with self.assertRaises(ErrorOraculo):
            self.habla("grok")
        self.assertEqual(otro.peticiones, [])

    def test_sin_conexion_se_dice(self):
        self.enterContext(mock.patch.dict(motores.SITIOS, gemini="http://127.0.0.1:9"))
        llaves.guardar("gemini", CLAVE)
        with self.assertRaisesRegex(ErrorOraculo, "conectar"):
            self.habla("gemini")

    def test_todo_lo_que_sale_del_equipo_va_cifrado(self):
        self.assertEqual({re.match(r"\w+", sitio)[0] for sitio in motores.SITIOS.values()}, {"https"})


class Modelos(ConLlaves):
    def test_trae_los_que_sirven_para_hablar(self):
        s = self.servir(lambda p: (200, [], json.dumps({"data": [{"id": "models/gemini-9-flash"}, {"id": "gemini-embedding-2"}, {"id": "imagen-4"}, {"id": "gemini-1-pro"}, {"id": "--mal"}, {"otro": 1}]}).encode()))
        for voz, ruta in (("gemini", "/gemini/models"), ("api", "/api/models?limit=1000")):
            llaves.guardar(voz, CLAVE)
            self.assertEqual(motores.modelos(voz), ["gemini-1-pro", "gemini-9-flash"])
            self.assertEqual((s.peticiones[-1].metodo, s.peticiones[-1].objetivo), ("GET", ruta))
        self.assertEqual(s.peticiones[-1].cabeceras["x-api-key"], CLAVE)

    def test_sin_clave_no_sale_nada(self):
        s = self.servir(lambda p: (200, [], b"{}"))
        for voz in ("gemini", "api", "compat", "reglas", "nadie", None, []):
            with self.subTest(voz), self.assertRaises(ErrorOraculo):
                motores.modelos(voz)
        self.assertEqual(s.peticiones, [])

    def test_si_la_clave_no_vale_se_sabe_al_momento(self):
        self.servir(lambda p: (401, [], b"{}"))
        llaves.guardar("openai", CLAVE)
        with self.assertRaisesRegex(ErrorOraculo, "clave"):
            motores.modelos("openai")


class EnLaVentana(ConLlaves, ConServidor):
    def test_se_guarda_se_prueba_y_se_quita_sin_volver_a_ensenarla(self):
        self.servir(lambda p: (200, [], b'{"data": [{"id": "gemini-9-flash"}]}'))
        antes = self.api("GET", "voces")[1]["voces"]
        self.assertEqual((antes["gemini"]["llave"]["puesta"], bool(antes["gemini"]["falta"])), ("", True))
        self.assertNotIn("llave", antes["ollama"])
        respuestas = [self.api("POST", "llave", {"voz": "gemini", "clave": CLAVE}), self.api("POST", "modelos", {"voz": "gemini"}), self.api("GET", "voces")]
        self.assertEqual([estado for estado, _ in respuestas], [200, 200, 200])
        self.assertEqual(respuestas[1][1], {"modelos": ["gemini-9-flash"]})
        self.assertEqual((respuestas[2][1]["voces"]["gemini"]["llave"]["puesta"], respuestas[2][1]["voces"]["gemini"]["falta"]), ("guardada", ""))
        self.assertNotIn(CLAVE, json.dumps(respuestas))
        self.assertEqual(self.api("POST", "llave", {"voz": "gemini", "quitar": True})[0], 200)
        self.assertEqual(llaves.valor("gemini"), "")

    def test_una_contrasena_metida_en_la_direccion_no_llega_a_la_pagina(self):
        with mock.patch.dict(os.environ, EYEOFGOD_IA_URL="https://yo:secreto@x.example/v1"):
            self.assertNotIn("secreto", json.dumps(self.api("GET", "voces")[1]))

    def test_lo_que_no_vale_se_dice(self):
        for datos in ({}, {"voz": "gemini"}, {"voz": "gemini", "clave": "a b"}, {"voz": "claude", "clave": CLAVE}, {"voz": "compat", "clave": CLAVE, "direccion": "http://api.groq.com/v1"}, {"voz": "compat", "clave": "", "direccion": 7}):
            with self.subTest(datos):
                estado, r = self.api("POST", "llave", datos)
                self.assertEqual(estado, 400)
                self.assertNotIn(CLAVE, r["error"])
        self.assertEqual(self.api("POST", "modelos", {"voz": "gemini"})[0], 400)


if __name__ == "__main__":
    unittest.main()
