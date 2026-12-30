"""Sesiones firmadas que valen igual con la firma cambiada."""

import base64
import hashlib
import hmac
import json
import unittest

from ojodedios.fases import tokens
from ojodedios.examen.web import firmar
from ojodedios.informe.reporte import reporte
from ojodedios.sesion import TOKEN_CAMBIADO, Sesion
from tests.laboratorio import ServidorHTTP
from tests.objetivo import TEXTO, contexto_de_web, pagina

CLAVE = b"una clave larga y rara, que nadie adivina"
MODULO = "rra6jEdYZd-Ttdri7v9JMWFa2UXgD1gW9uMyQlbjWdpsA6Qaat4nCWxEvptgnERfzR9WJZ9aaWTIkn5940NJihUlVj4pf1noDNY6uwsVUMlzEJe-co3yrkKBnSGBjDh6wlGtHKROysOqCNOzMG6BmfFDXs7vAqV_vqme_3z2C9M"
PUBLICA = """-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCutrqMR1hl35O12uLu/0kxYVrZ
ReAPWBb24zJCVuNZ2mwDpBpq3icJbES+m2CcRF/NH1Yln1ppZMiSfn3jQ0mKFSVW
Pil/WegM1jq7CxVQyXMQl75yjfKuQoGdIYGMOHrCUa0cpE7Kw6oI07MwboGZ8UNe
zu8CpX++qZ7/fPYL0wIDAQAB
-----END PUBLIC KEY-----
"""


def leer(trozo):
    return json.loads(base64.urlsafe_b64decode(trozo + "=" * (-len(trozo) % 4)))


def sellada(token, clave):
    texto, _, firma = token.rpartition(".")
    return hmac.compare_digest(base64.urlsafe_b64encode(hmac.digest(clave, texto.encode(), hashlib.sha256)).rstrip(b"=").decode(), firma)


# ---- cómo comprueba la firma cada servidor -----------------------------------

def bien(token):
    return leer(token.split(".")[0])["alg"] == "HS256" and sellada(token, CLAVE)


def sin_mirarla(_):
    return True


def se_cree_que_no_lleva(token):
    return leer(token.split(".")[0])["alg"].lower() == "none" or bien(token)


def coge_la_clave_de_donde_le_digan(token):
    return sellada(token, b"" if leer(token.split(".")[0]).get("kid", "").endswith("/dev/null") else CLAVE)


def confunde_la_clave(token):
    """Firma con la privada, pero comprueba con la pública y con el algoritmo que diga el token."""
    return token == DE_RSA or leer(token.split(".")[0])["alg"] == "HS256" and sellada(token, PUBLICA.encode())


def se_fia_de_la_que_trae(token):
    """Comprueba la firma, sí: con la clave que viene escrita en el propio token."""
    dice = leer(token.split(".")[0])
    if "jwk" not in dice:
        return token == DE_RSA
    n, e = (int.from_bytes(base64.urlsafe_b64decode(dice["jwk"][x] + "==")) for x in "ne")
    firma = pow(int.from_bytes(base64.urlsafe_b64decode(token.rpartition(".")[2] + "==")), e, n).to_bytes(256)
    return firma.startswith(b"\0\1\xff") and firma.endswith(b"\0" + bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(token.rpartition(".")[0].encode()).digest())


def de_base64(cosa):
    return base64.urlsafe_b64encode(json.dumps(cosa).encode()).rstrip(b"=").decode()


ANA = {"usuario": "ana"}
BUENO = firmar(ANA, CLAVE)
CON_KID = f"{de_base64({'alg': 'HS256', 'kid': 'claves/1'})}.{de_base64(ANA)}"
CON_KID += "." + base64.urlsafe_b64encode(hmac.digest(CLAVE, CON_KID.encode(), hashlib.sha256)).rstrip(b"=").decode()
DE_RSA = f"{de_base64({'alg': 'RS256', 'kid': '1'})}.{de_base64(ANA)}.{'A' * 171}"


class SinComprobar(unittest.TestCase):
    def mirar(self, vale, token=BUENO, pegado="pase={}", quita=False):
        def responder(p):
            if p.ruta == "/.well-known/jwks.json" and vale is confunde_la_clave:
                return 200, [("Content-Type", "application/json")], json.dumps({"keys": [{"kty": "RSA", "kid": "1", "alg": "RS256", "n": MODULO, "e": "AQAB"}]}).encode()
            llega = p.cabeceras.get("Cookie", "").removeprefix("pase=") or p.cabeceras.get("Authorization", "").removeprefix("Bearer ")
            entra = llega.count(".") == 2 and vale(llega)
            if p.ruta == "/ayuda":
                return 200, [TEXTO], pagina("Pregunta lo que quieras a cualquier hora del día")
            if p.ruta == "/mia" and entra:
                return 200, [TEXTO], pagina(f"Hola, {leer(llega.split('.')[1])['usuario']}. Tienes 1250 dracmas ahorrados y dos lanzas pendientes")
            return (302, [("Location", "/ayuda"), *([("Set-Cookie", "pase=; Max-Age=0")] if quita else [])], b"") if p.ruta == "/mia" else (404, [TEXTO], pagina("No está"))
        self.sitio = self.enterContext(ServidorHTTP(responder))
        self.base = f"http://127.0.0.1:{self.sitio.puerto}"
        self.ctx = contexto_de_web(self, self.sitio.puerto)
        self.sesion = Sesion.pegada("A", f"{self.base}/ayuda", pegado.format(token))
        return tokens.sin_comprobar(self.ctx, self.base, self.sesion, [f"{self.base}/mia"])

    def test_con_la_firma_bien_mirada_no_hay_nada(self):
        for token in (BUENO, CON_KID):
            self.assertEqual(self.mirar(bien, token), [])

    def test_ni_la_mira(self):
        h, = self.mirar(sin_mirarla)
        self.assertEqual((h.tipo, h.severidad, h.confianza, h.parametro, h.url), ("firma-sin-comprobar", "critica", "confirmada", "pase", f"{self.base}/mia"))
        self.assertIn("al azar", h.evidencia)

    def test_se_cree_que_no_hace_falta(self):
        h, = self.mirar(se_cree_que_no_lleva)
        self.assertIn("none", h.evidencia)

    def test_coge_la_clave_del_fichero_que_le_digan(self):
        h, = self.mirar(coge_la_clave_de_donde_le_digan, CON_KID)
        self.assertIn("kid", h.evidencia)

    def test_usa_la_clave_publica_como_si_fuera_secreta(self):
        h, = self.mirar(confunde_la_clave, DE_RSA)
        self.assertIn("pública", h.evidencia)

    def test_se_fia_de_la_clave_que_trae_el_propio_token(self):
        h, = self.mirar(se_fia_de_la_que_trae, DE_RSA)
        self.assertIn("dentro del propio token", h.evidencia)

    def test_tambien_en_una_cabecera(self):
        h, = self.mirar(sin_mirarla, pegado="Authorization: Bearer {}")
        self.assertEqual(h.parametro, "Authorization")
        self.assertIn(f"Authorization: Bearer {TOKEN_CAMBIADO}", h.reproducir)

    def test_dice_en_que_sitio_va_el_token_cambiado(self):
        h, = self.mirar(sin_mirarla)
        self.assertIn(f"'Cookie: pase={TOKEN_CAMBIADO}'", h.reproducir)
        self.assertIn("cambiado como dice «Prueba»", reporte(h, self.ctx.estado))
        self.assertIn("YOUR_MODIFIED_TOKEN", reporte(h, self.ctx.estado, True))

    def test_lo_que_se_ve_sin_el_token_no_dice_nada(self):
        self.mirar(sin_mirarla)
        self.assertEqual(tokens.sin_comprobar(self.ctx, self.base, self.sesion, [f"{self.base}/ayuda"]), [])

    def test_la_sesion_de_verdad_no_se_toca_ni_se_ensena(self):
        h = self.mirar(se_cree_que_no_lleva, quita=True)[0]
        self.assertEqual([g.valor for g in self.sesion.galletas], [BUENO])
        self.assertNotIn(BUENO[:40], f"{h.evidencia} {h.reproducir} {h.descripcion}")
        self.assertNotIn(BUENO[:40], (self.ctx.carpeta / "registro.log").read_text())
