import base64
import hashlib
import hmac
import json
import subprocess
import unittest

from ojodedios.analisis.firmas import SIN_FIRMA, clave_tonta, para_comprobar
from ojodedios.firmas.claves_tontas import CLAVES
from ojodedios.modelo import cada_orden

DE_JWT_IO = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ"
             ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")


def jwt(clave, algoritmo="HS256", firma=None):
    def b64(x):
        return base64.urlsafe_b64encode(x).rstrip(b"=").decode()
    texto = f'{b64(json.dumps({"alg": algoritmo, "typ": "JWT"}).encode())}.{b64(b"{}")}'
    resumen = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}.get(algoritmo, hashlib.sha256)
    return f"{texto}.{b64(hmac.new(clave.encode(), texto.encode(), resumen).digest()) if firma is None else firma}"


class Firmas(unittest.TestCase):
    def test_los_ejemplos_publicados_de_cada_formato(self):
        self.assertEqual(clave_tonta(DE_JWT_IO), ("JWT HS256", "your-256-bit-secret"))
        for hecha_con_flask in ("eyJsb2dnZWRfaW4iOmZhbHNlfQ.azU4eg.kNdILiaKBi3zxHyodnCHx807j1k", ".eJyrVkpUslKqGCZAqRYAvw9f3A.azU4eg.HC_cQrnz10Y8iEImFmB7y2BTUIc"):
            self.assertEqual(clave_tonta(hecha_con_flask), ("sesión de Flask", "CHANGEME"))
        self.assertEqual(clave_tonta("s:hello.DGDUkGlIkCzPz+C0B064FNgHdEjox7ch8tOBGslZ5QI", ["tobiiscool"]), ("cookie de Express", "tobiiscool"))
        self.assertEqual(clave_tonta("s%3Ahello.DGDUkGlIkCzPz%2BC0B064FNgHdEjox7ch8tOBGslZ5QI", ["tobiiscool"]), ("cookie de Express", "tobiiscool"))

    def test_la_orden_para_comprobarla_da_la_misma_firma(self):
        """Con el openssl de verdad: quien reciba el reporte la va a ejecutar tal cual."""
        flask = "eyJsb2dnZWRfaW4iOmZhbHNlfQ.azU4eg.kNdILiaKBi3zxHyodnCHx807j1k"
        for valor, formato, clave in ((jwt("secret"), "JWT HS256", "secret"), (jwt("it's $HOME; id", "HS384"), "JWT HS384", "it's $HOME; id"), (jwt("a b", "HS512"), "JWT HS512", "a b"),
                                      (flask, "sesión de Flask", "CHANGEME")):
            with self.subTest(formato):
                antes, _, firma = valor.rpartition(".")
                orden = para_comprobar(formato, clave)
                self.assertEqual(cada_orden(orden), [orden])
                salida = subprocess.run(["sh", "-c", orden.replace(SIN_FIRMA, antes)], capture_output=True, text=True, timeout=10).stdout
                self.assertEqual(salida.strip(), firma)
        for formato in ("JWT sin firma", "cookie de Express"):
            self.assertEqual(para_comprobar(formato, "x"), "")

    def test_los_tres_tamanos_de_jwt(self):
        for algoritmo in ("HS256", "HS384", "HS512"):
            self.assertEqual(clave_tonta(jwt("secret", algoritmo)), (f"JWT {algoritmo}", "secret"))

    def test_un_jwt_sin_firma(self):
        for alg in ("none", "None"):
            self.assertEqual(clave_tonta(jwt("", alg, firma="")), ("JWT sin firma", ""))

    def test_con_una_clave_buena_no_hay_nada_que_decir(self):
        self.assertIsNone(clave_tonta(jwt("k9$Lw2!vQz7@pR4#xT8")))
        self.assertIsNone(clave_tonta(jwt("secret", "RS256")))

    def test_lo_que_no_es_una_firma(self):
        for valor in ("", "hola", "a.b.c", "s:", "s:a.b", "eyJ.eyJ.x", "1.2.3", "é.é.é", "eyJhbGciOiJIUzI1NiJ9..", "%%%", "." * 40, "eyJhbGciOlsxXX0.e30.AAAA"):
            self.assertIsNone(clave_tonta(valor), valor)

    def test_la_lista_no_repite(self):
        self.assertEqual(len(CLAVES), len(set(CLAVES)))
        self.assertGreater(len(CLAVES), 150)
