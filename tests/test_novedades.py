"""Pruebas de las mejoras, correcciones de concurrencia y funciones nuevas."""

from __future__ import annotations

import http.client
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from ojodedios import cli, externas, importar
from ojodedios.alcance import Alcance
from ojodedios.analisis.firmas import a_base64, auditar_jwt
from ojodedios.consola import Consola
from ojodedios.fases import escondidos, rastreo
from ojodedios.modelo import Estado, Hallazgo
from ojodedios.motor import Contexto, Opciones
from ojodedios.programa import pedido
from ojodedios.programa.servidor import POLITICA_INFORME, Servidor
from ojodedios.programa.trabajo import Trabajo
from ojodedios.red import _Conexion


def _jwt(cabecera: dict, payload: dict, firma: str = "firmaValida123") -> str:
    c = a_base64(json.dumps(cabecera, separators=(",", ":")).encode())
    p = a_base64(json.dumps(payload, separators=(",", ":")).encode())
    return f"{c}.{p}.{firma}"


class AuditoriaJWTPasiva(unittest.TestCase):
    def test_detecta_cabeceras_peligrosas_kid_secretos_y_sin_exp(self):
        tok_jku = _jwt({"alg": "RS256", "jku": "https://evil.example/jwks.json"}, {"sub": "1", "exp": 9999999999})
        cods_jku = {c for c, *_ in auditar_jwt(tok_jku)}
        self.assertIn("jwt-cabecera-externa", cods_jku)

        tok_kid = _jwt({"alg": "HS256", "kid": "../../etc/passwd"}, {"sub": "1", "exp": 9999999999})
        self.assertIn("jwt-kid-manipulable", {c for c, *_ in auditar_jwt(tok_kid)})

        tok_sec = _jwt({"alg": "HS256"}, {"sub": "1", "password": "MiPasswordSuperSecreta!", "exp": 9999999999})
        hallazgos_sec = auditar_jwt(tok_sec)
        self.assertIn("jwt-secreto-expuesto", {c for c, *_ in hallazgos_sec})
        self.assertNotIn("MiPasswordSuperSecreta!", str(hallazgos_sec))

        tok_exp = _jwt({"alg": "HS256"}, {"sub": "ana", "role": "admin"})
        self.assertIn("jwt-sin-caducidad", {c for c, *_ in auditar_jwt(tok_exp)})

    def test_gemelo_sano_sin_falsos_positivos(self):
        sano = _jwt({"alg": "HS256", "typ": "JWT", "kid": "clave-2026-01"}, {"sub": "ana", "role": "user", "exp": 9999999999})
        self.assertEqual(auditar_jwt(sano), [])

        no_sesion = _jwt({"alg": "RS256"}, {"iss": "acme", "scope": "read"})
        self.assertEqual(auditar_jwt(no_sesion), [])

        self.assertEqual(auditar_jwt("no-es-un-jwt"), [])

    def test_adivinar_en_escondidos_registra_y_enmascara(self):
        tok = _jwt({"alg": "RS256", "jku": "https://atacante.invalid/jwks.json"}, {"sub": "admin", "password": "SecretPassword42"})
        with tempfile.TemporaryDirectory() as tmp:
            carpeta = Path(tmp)
            alcance = Alcance.de_texto("https://app.example\n")
            ctx = Contexto(alcance, Opciones(modo="normal"), Estado("prueba"), carpeta, Consola())
            try:
                adiv = escondidos.adivinar(ctx, {tok: ("https://app.example/api", "token")})
                self.assertEqual(adiv, 0)
                codigos = {h.tipo for h in ctx.estado.hallazgos.values()}
                self.assertIn("jwt-cabecera-externa", codigos)
                self.assertIn("jwt-secreto-expuesto", codigos)
                for h in ctx.estado.hallazgos.values():
                    self.assertNotIn("SecretPassword42", h.evidencia)
                    self.assertNotIn(tok, h.evidencia)
            finally:
                ctx.cerrar()


class SemillasYRastreo(unittest.TestCase):
    def test_semillas_openapi_y_texto_se_acotan_al_alcance(self):
        openapi = json.dumps({
            "openapi": "3.0.0",
            "paths": {
                "/api/v1/usuarios": {"get": {}},
                "/api/v1/salud": {"get": {}},
            },
        })
        esquema = importar.importar_texto(openapi)
        semillas = importar.semillas_de(esquema)
        self.assertEqual(semillas, ["/api/v1/usuarios", "/api/v1/salud"])

        with tempfile.TemporaryDirectory() as tmp:
            ruta = Path(tmp) / "rutas.txt"
            ruta.write_text("# comentario\nGET https://app.example/privado\nPOST https://fuera.invalid/mal\n/locales\n", encoding="utf-8")
            cargadas = importar.cargar_semillas(ruta)
            self.assertEqual(cargadas, ["https://app.example/privado", "https://fuera.invalid/mal", "/locales"])

            alcance = Alcance.de_texto("https://app.example\n")
            ctx = Contexto(alcance, Opciones(semillas=cargadas), Estado("prueba"), Path(tmp), Consola())
            try:
                para_app = rastreo._semillas_para(ctx, "https://app.example")
                self.assertEqual(para_app, ["https://app.example/privado", "https://app.example/locales"])
                self.assertNotIn("https://fuera.invalid/mal", para_app)
            finally:
                ctx.cerrar()

    def test_filtro_binario_respeta_svg(self):
        self.assertTrue(rastreo._es_binario("image/png"))
        self.assertTrue(rastreo._es_binario("application/wasm"))
        self.assertFalse(rastreo._es_binario("image/svg+xml"))
        self.assertFalse(rastreo._es_binario("application/javascript"))

    def test_cli_semillas_carga_y_ignora_en_pasivo(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            alc = base / "alcance.txt"
            alc.write_text("@autorizacion: es mio\nhttps://app.example\n", encoding="utf-8")
            sem = base / "api.json"
            sem.write_text(json.dumps({"openapi": "3.0.0", "paths": {"/v1/estado": {"get": {}}}}), encoding="utf-8")
            out = base / "res"
            p = cli._analizador().parse_args(["escanear", str(alc), "--semillas", str(sem), "--salida", str(out)])
            _, opciones, _ = cli._preparar(alc, p, Consola())
            self.assertEqual(opciones.semillas, ["/v1/estado"])

            p_pasivo = cli._analizador().parse_args(["escanear", str(alc), "--pasivo", "--semillas", str(sem), "--salida", str(out)])
            _, op_pasivo, _ = cli._preparar(alc, p_pasivo, Consola())
            self.assertEqual(op_pasivo.semillas, [])

    def test_pedido_semillas_valida_y_omite_en_pasivo(self):
        ped = pedido.leer({"objetivo": "app.example", "permiso": "mio", "detalle": "mío", "modo": "normal", "semillas": ["/api/ok"]})
        self.assertEqual(ped.opciones.semillas, ["/api/ok"])
        ped_pasivo = pedido.leer({"objetivo": "app.example", "permiso": "mio", "detalle": "mío", "modo": "pasivo", "semillas": ["/api/ok"]})
        self.assertEqual(ped_pasivo.opciones.semillas, [])


class ConcurrenciaYRed(unittest.TestCase):
    def test_motor_bitacora_persistente_y_cierre_limpio(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = Contexto(Alcance.de_texto("https://app.example\n"), Opciones(), Estado("prueba"), Path(tmp), Consola())
            ctx._anotar_peticion("GET", "https://app.example/a", "200")
            ctx.cerrar()
            ctx._anotar_peticion("GET", "https://app.example/b", "200")
            log = (Path(tmp) / "peticiones.log").read_text(encoding="utf-8")
            self.assertIn("/a\t200", log)
            self.assertIn("/b\t200", log)

    def test_red_tunel_peek_no_consume_bytes_siguientes(self):
        a, b = socket.socketpair()
        try:
            con = _Conexion.__new__(_Conexion)
            con.tunel = "app.example"
            con.port = 443
            con.sock = a
            b.settimeout(2)
            a.settimeout(2)

            def enviar_en_trozos():
                pet = b.recv(512)
                assert b"CONNECT app.example:443" in pet
                b.sendall(b"HTTP/1.1 200 Connection ")
                b.sendall(b"Established\r\nProxy-Agent: test\r\n\r")
                b.sendall(b"\nTLS_BYTES_DEL_TUNEL")

            hilo = threading.Thread(target=enviar_en_trozos)
            hilo.start()
            con._abrir_tunel()
            hilo.join(2)
            self.assertEqual(a.recv(64), b"TLS_BYTES_DEL_TUNEL")
        finally:
            a.close()
            b.close()

    def test_externas_parar_todo_seguro(self):
        with externas._cerrojo:
            inicial = len(externas._vivos)
        self.assertGreaterEqual(inicial, 0)
        externas.parar_todo()


class ServidorExportarGrafoImportar(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.raiz = Path(self.tmp.name)
        self.carpeta = self.raiz / "acme" / "2026-12-31_010203"
        self.carpeta.mkdir(parents=True)
        (self.carpeta / "alcance.txt").write_text("https://acme.example\n", encoding="utf-8")
        estado = Estado(programa="Acme", inicio="2026-12-31T01:02:03", fin="2026-12-31T01:03:00")
        estado.webs["https://acme.example"] = {"inicio": "https://acme.example", "host": "acme.example"}
        estado.hallazgos["h1"] = Hallazgo("cabecera-falta", "Falta CSP", "baja", "confirmada", "https://acme.example", url="https://acme.example")
        estado.guardar(self.carpeta / "estado.json")
        self.srv = Servidor(Trabajo(self.raiz))
        self.srv.empezar()

    def tearDown(self):
        self.srv.cerrar()
        self.tmp.cleanup()

    def _req(self, metodo: str, ruta: str, cuerpo: dict | None = None, cabeceras: dict | None = None) -> tuple[int, dict, bytes]:
        con = http.client.HTTPConnection("127.0.0.1", self.srv.puerto, timeout=5)
        try:
            hdrs = {"X-Clave": self.srv.clave, "Origin": f"http://{self.srv.sitio}", **(cabeceras or {})}
            data = None
            if cuerpo is not None:
                data = json.dumps(cuerpo).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
            con.request(metodo, ruta, body=data, headers=hdrs)
            resp = con.getresponse()
            return resp.status, dict(resp.getheaders()), resp.read()
        finally:
            con.close()

    def test_inicio_grafo_y_aislamiento_firmas(self):
        st, _, raw = self._req("GET", "/api/inicio")
        self.assertEqual(st, 200)
        ant = json.loads(raw)["anteriores"][0]
        self.assertIn("grafo", ant)
        self.assertIn("informe", ant)

        st_g, hdrs_g, body_g = self._req("GET", ant["grafo"])
        self.assertEqual(st_g, 200)
        self.assertEqual(hdrs_g.get("Content-Security-Policy"), POLITICA_INFORME)
        self.assertIn(b"Acme", body_g)

        # La firma de informe no abre el grafo (y viceversa)
        firma_informe = ant["informe"].rsplit("/", 1)[-1]
        id_escaneo = "acme/2026-12-31_010203"
        st_bad, _, _ = self._req("GET", f"/grafo/{id_escaneo}/{firma_informe}")
        self.assertEqual(st_bad, 404)

    def test_exportar_sarif_json_csv(self):
        id_esc = "acme/2026-12-31_010203"
        for fmt in ("sarif", "json", "csv"):
            st, _, raw = self._req("GET", f"/api/exportar?id={id_esc}&formato={fmt}")
            self.assertEqual(st, 200)
            res = json.loads(raw)
            self.assertTrue(res["nombre"].endswith(f".{fmt}"))
            self.assertTrue(res["contenido"])
        st_err, _, _ = self._req("GET", f"/api/exportar?id={id_esc}&formato=xml")
        self.assertEqual(st_err, 400)

    def test_importar_admite_esquema_mayor_a_128kb_y_mantiene_limite_en_escanear(self):
        rutas = {f"/api/r/{i}": {"get": {}} for i in range(5500)}
        grande = json.dumps({"openapi": "3.0.0", "paths": rutas})
        self.assertGreater(len(grande.encode()), 128 * 1024)
        st, _, raw = self._req("POST", "/api/importar", {"contenido": grande})
        self.assertEqual(st, 200)
        res = json.loads(raw)
        self.assertEqual(res["total"], 5500)
        self.assertEqual(len(res["semillas"]), importar.MAXIMO_SEMILLAS)

        st_esc, _, _ = self._req("POST", "/api/escanear", {"objetivo": "a" * (140 * 1024)})
        self.assertEqual(st_esc, 413)

        st_noauth, _, _ = self._req("POST", "/api/importar", {"contenido": "{}"}, cabeceras={"X-Clave": "mala"})
        self.assertEqual(st_noauth, 403)


if __name__ == "__main__":
    unittest.main()
