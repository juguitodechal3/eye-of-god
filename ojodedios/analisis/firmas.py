"""Si lo que un servidor da firmado (JWT, sesiones de Flask, cookies de Express) lleva una clave de las que sabe todo el mundo.

También hace los tokens con los que se ve si un servidor comprueba esa firma. Todo se calcula aquí: no se manda nada a nadie.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import re
import secrets
import shlex
from collections.abc import Iterable
from functools import cache
from urllib.parse import unquote

from ..firmas.claves_tontas import CLAVES

JWT = re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]*", re.A)
_EN_MEDIO = re.compile(r"(?<![\w-])(?>[\w-]*?(?=eyJ))(eyJ[\w-]++\.[\w-]++\.[\w-]*)", re.A)  # de cada tirada de letras mira solo el primer «eyJ»: si ese no vale, los demás tampoco
_RESUMENES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
_FLASK = re.compile(r"(\.?[\w-]+\.[\w-]{6,8})\.([\w-]{27})", re.A)
_DE_FLASK = "sesión de Flask"
SIN_FIRMA = "TU_CREDENCIAL_SIN_LA_FIRMA"  # en una orden, donde va lo que da el sitio hasta el último punto
_RSA = bytes.fromhex("06092a864886f70d0101010500")  # así se llaman en ASN.1 los dos tipos de clave
_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")  # lo que va delante de un resumen SHA-256 firmado
_E = 65537  # el exponente público que usa todo el mundo
_P256 = bytes.fromhex("06072a8648ce3d020106082a8648ce3d030107")
_EXPRESS = re.compile(r"s:(.+)\.([A-Za-z0-9+/]{43})", re.S)


def los_jwt(texto: str) -> set[str]:
    """Los que lleve dentro un texto, aunque vayan pegados a otra cosa."""
    return set(_EN_MEDIO.findall(texto))


def clave_tonta(valor: str, propias: Iterable[str] = ()) -> tuple[str, str] | None:
    """El formato y la clave, si se adivina. `propias` son las que salen del nombre del sitio."""
    valor = unquote(valor.strip('"')).removeprefix("Bearer ")
    formato, texto, firma, calcular = _leer(valor)
    if formato == "JWT sin firma":
        return formato, ""
    if not formato:
        return None
    for clave in (*CLAVES, *propias):
        if hmac.compare_digest(calcular(clave.encode(), texto), firma):
            return formato, clave
    return None


_SENSIBLES_JWT = {"password", "passwd", "pass", "pwd", "secret", "api_key", "apikey", "private_key", "token_secret", "contrasena", "contraseña", "clave"}
_SESION_JWT = {"sub", "user", "username", "email", "role", "admin", "uid"}


def auditar_jwt(valor: str) -> list[tuple[str, str, str, str]]:
    """Revisión pasiva de un JWT: devuelve (codigo, titulo, severidad, evidencia) sin mostrar valores sensibles."""
    valor = unquote(valor.strip('"')).removeprefix("Bearer ")
    if not JWT.fullmatch(valor):
        return []
    cab_b64, dat_b64, _ = valor.split(".")
    try:
        cab = json.loads(de_base64(cab_b64))
        dat = json.loads(de_base64(dat_b64))
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return []
    if not isinstance(cab, dict) or not isinstance(dat, dict):
        return []
    hallazgos: list[tuple[str, str, str, str]] = []
    if externas := [k for k in ("jku", "x5u") if k in cab and cab[k]]:
        hallazgos.append(("jwt-cabecera-externa", "JWT con referencia externa de clave", "alta", f"cabecera incluye {', '.join(externas)}"))
    kid = cab.get("kid")
    if isinstance(kid, str) and (".." in kid or kid.startswith("/") or any(c in kid for c in ("\\", "'", '"', ";", "`", "\x00"))):
        hallazgos.append(("jwt-kid-manipulable", "JWT con identificador de clave manipulable (kid)", "media", f"parámetro kid con caracteres peligrosos ({len(kid)} caracteres)"))
    sensibles = [str(k) for k, v in dat.items() if str(k).lower() in _SENSIBLES_JWT and isinstance(v, (str, int, float)) and str(v)]
    if sensibles:
        hallazgos.append(("jwt-secreto-expuesto", "JWT con datos sensibles en claro", "alta", f"incluye en el payload los campos {', '.join(sensibles[:4])} (sin cifrar)"))
    alg = str(cab.get("alg", "")).lower()
    if alg != "none" and "exp" not in dat and (_SESION_JWT & {str(k).lower() for k in dat}):
        hallazgos.append(("jwt-sin-caducidad", "JWT de sesión sin fecha de caducidad (exp)", "baja", "identifica usuario o rol pero no declara exp"))
    return hallazgos


def para_comprobar(formato: str, clave: str) -> str:
    """La orden que firma otra vez con esa clave: si sale lo mismo que puso el servidor, la clave es esa."""
    a_mano = f"printf %s {SIN_FIRMA} | openssl dgst"
    en_letras = "-binary | openssl base64 -A | tr '+/' '-_' | tr -d ="
    if formato.removeprefix("JWT ") in _RESUMENES:
        return f"{a_mano} -sha{formato[-3:]} -hmac {shlex.quote(clave)} {en_letras}"
    if formato == _DE_FLASK:  # no firma con la clave tal cual: saca otra de ella
        return f"{a_mano} -sha1 -mac HMAC -macopt hexkey:$(printf %s cookie-session | openssl dgst -sha1 -hmac {shlex.quote(clave)} | sed 's/.* //') {en_letras}"
    return ""


def _leer(valor: str):
    nada = ("", b"", b"", None)
    try:
        if JWT.fullmatch(valor):
            cabecera, _, firma = valor.split(".")
            datos = json.loads(de_base64(cabecera))
            alg = datos.get("alg") if isinstance(datos, dict) else None
            if isinstance(alg, str) and alg.lower() == "none" and not firma:
                return "JWT sin firma", b"", b"", None
            if isinstance(alg, str) and alg in _RESUMENES and firma:
                return f"JWT {alg}", valor.rpartition(".")[0].encode(), de_base64(firma), lambda clave, texto: hmac.digest(clave, texto, _RESUMENES[alg])
        if m := _FLASK.fullmatch(valor):
            return _DE_FLASK, m[1].encode(), de_base64(m[2]), lambda clave, texto: hmac.digest(hmac.digest(clave, b"cookie-session", hashlib.sha1), texto, hashlib.sha1)
        if m := _EXPRESS.fullmatch(valor):
            return "cookie de Express", m[1].encode(), base64.b64decode(m[2] + "="), lambda clave, texto: hmac.digest(clave, texto, hashlib.sha256)
    except (ValueError, binascii.Error):  # parecía una firma y no lo era
        pass
    return nada


def de_base64(texto: str) -> bytes:
    return base64.urlsafe_b64decode(texto + "=" * (-len(texto) % 4))


def a_base64(datos: bytes) -> str:
    return base64.urlsafe_b64encode(datos).rstrip(b"=").decode()


# ---- para ver si alguien comprueba la firma ----------------------------------

def rehacer(cabecera: dict, datos: str, clave: bytes | None = None) -> str:
    """Un JWT con esos datos, tal como venían, firmado con esa clave o sin firmar."""
    texto = f"{a_base64(json.dumps(cabecera, separators=(',', ':')).encode())}.{datos}"
    return f"{texto}.{'' if clave is None else a_base64(hmac.digest(clave, texto.encode(), hashlib.sha256))}"


def con_su_clave(cabecera: dict, datos: str) -> str:
    """Un JWT firmado con una clave de usar y tirar, que lleva escrita dentro la forma de comprobarla."""
    modulo, secreto = _clave_rsa()
    jwk = {"kty": "RSA", "n": a_base64(modulo.to_bytes(256)), "e": a_base64(_E.to_bytes(3))} | ({"kid": cabecera["kid"]} if "kid" in cabecera else {})
    texto = f"{a_base64(json.dumps(cabecera | {'alg': 'RS256', 'jwk': jwk}, separators=(',', ':')).encode())}.{datos}"
    resumen = _SHA256 + hashlib.sha256(texto.encode()).digest()
    relleno = b"\0\1" + b"\xff" * (253 - len(resumen)) + b"\0" + resumen
    return f"{texto}.{a_base64(pow(int.from_bytes(relleno), secreto, modulo).to_bytes(256))}"


@cache
def _clave_rsa() -> tuple[int, int]:
    """El módulo y el exponente secreto. No protege nada: basta con que parezca buena."""
    pequenos = math.prod(n for n in range(3, 2000, 2) if all(n % d for d in range(3, math.isqrt(n) + 1, 2)))

    def primo() -> int:
        while True:
            n = secrets.randbits(1024) | 3 << 1022 | 1
            if math.gcd(n, pequenos) == 1 and n % _E != 1 and pow(2, n - 1, n) == 1:
                return n
    p, q = primo(), primo()
    return p * q, pow(_E, -1, (p - 1) * (q - 1))


def publicas(jwks: str) -> list[str]:
    """Las claves públicas de una lista JWKS, escritas como suelen guardarlas los servidores (PEM)."""
    try:
        claves = json.loads(jwks)["keys"]
        return [_pem(der) for c in claves if (der := _der(c))]
    except (ValueError, KeyError, TypeError, AttributeError):
        return []


def _der(clave: dict) -> bytes:
    if clave.get("kty") == "RSA":
        numeros = b"".join(_trozo(2, b"\0" + n if n[0] > 127 else n) for n in (de_base64(clave["n"]), de_base64(clave["e"])))
        return _trozo(0x30, _trozo(0x30, _RSA) + _trozo(3, b"\0" + _trozo(0x30, numeros)))
    if clave.get("kty") == "EC" and clave.get("crv") == "P-256":
        return _trozo(0x30, _trozo(0x30, _P256) + _trozo(3, b"\0\4" + de_base64(clave["x"]) + de_base64(clave["y"])))
    return b""


def _trozo(clase: int, datos: bytes) -> bytes:
    """Un elemento de ASN.1: qué es, cuánto ocupa y lo que lleva dentro."""
    largo = len(datos)
    cuanto = bytes([largo]) if largo < 128 else bytes([0x80 + (n := (largo.bit_length() + 7) // 8)]) + largo.to_bytes(n)
    return bytes([clase]) + cuanto + datos


def _pem(der: bytes) -> str:
    texto = base64.b64encode(der).decode()
    return "-----BEGIN PUBLIC KEY-----\n" + "".join(f"{texto[i:i + 64]}\n" for i in range(0, len(texto), 64)) + "-----END PUBLIC KEY-----\n"
