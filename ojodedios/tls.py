"""Lector de certificados X.509 en DER.

`ssl` solo interpreta certificados que puede validar, y aquí interesan
precisamente los caducados y los autofirmados.
"""

from __future__ import annotations

import ipaddress

_CN, _O, _SAN = b"\x55\x04\x03", b"\x55\x04\x0a", b"\x55\x1d\x11"
_SECUENCIA, _OID, _OCTETOS, _UTC, _GENERALIZADA = 0x30, 0x06, 0x04, 0x17, 0x18
_VERSION, _EXTENSIONES, _SAN_DNS, _SAN_IP = 0xA0, 0xA3, 0x82, 0x87


class ErrorCertificado(ValueError):
    pass


def _tlv(d: bytes, i: int, tope: int) -> tuple[int, int, int]:
    """Devuelve (etiqueta, inicio, fin) del elemento que empieza en i."""
    etiqueta, largo = d[i], d[i + 1]
    i += 2
    if largo & 0x80:
        n = largo & 0x7F
        largo = int.from_bytes(d[i:i + n], "big")
        i += n
    if i + largo > tope:
        raise ErrorCertificado("certificado cortado")
    return etiqueta, i, i + largo


def _hijos(d: bytes, inicio: int, fin: int) -> list[tuple[int, int, int]]:
    salida = []
    while inicio < fin:
        elemento = _tlv(d, inicio, fin)
        salida.append(elemento)
        inicio = elemento[2]
    return salida


def _texto(d: bytes, etiqueta: int, a: int, b: int) -> str:
    return d[a:b].decode("utf-16-be" if etiqueta == 0x1E else "utf-8", "replace")


def _nombre(d: bytes, a: int, b: int) -> dict[bytes, str]:
    campos: dict[bytes, str] = {}
    for _, a1, b1 in _hijos(d, a, b):
        for _, a2, b2 in _hijos(d, a1, b1):
            (_, oa, ob), (etiqueta, va, vb) = _hijos(d, a2, b2)[:2]
            campos.setdefault(d[oa:ob], _texto(d, etiqueta, va, vb))
    return campos


def _fecha(d: bytes, etiqueta: int, a: int, b: int) -> str:
    s = d[a:b].decode("ascii").rstrip("Z")
    if etiqueta == _UTC:
        s = ("19" if s[:2] >= "50" else "20") + s
    return f"{s[:4]}-{s[4:6]}-{s[6:8]}T{s[8:10]}:{s[10:12]}:{s[12:14] or '00'}Z"


def leer_certificado(der: bytes) -> dict:
    try:
        return _leer(der)
    except (IndexError, ValueError) as e:
        raise ErrorCertificado(f"certificado ilegible: {e}") from e


def _leer(d: bytes) -> dict:
    _, a, b = _tlv(d, 0, len(d))
    _, a, b = _hijos(d, a, b)[0]
    campos = _hijos(d, a, b)
    if campos[0][0] == _VERSION:
        campos = campos[1:]
    _serie, _algoritmo, emisor, validez, sujeto, _clave, *extra = campos
    desde, hasta = _hijos(d, *validez[1:])
    datos_sujeto, datos_emisor = _nombre(d, *sujeto[1:]), _nombre(d, *emisor[1:])
    nombres, ips = [], []
    for etiqueta, a, b in extra:
        if etiqueta != _EXTENSIONES:
            continue
        for _, a1, b1 in _hijos(d, *_hijos(d, a, b)[0][1:]):
            partes = _hijos(d, a1, b1)
            if d[partes[0][1]:partes[0][2]] != _SAN:
                continue
            _, a2, b2 = _tlv(d, partes[-1][1], partes[-1][2])
            for etiqueta_san, a3, b3 in _hijos(d, a2, b2):
                if etiqueta_san == _SAN_DNS:
                    nombres.append(d[a3:b3].decode("ascii", "replace").lower())
                elif etiqueta_san == _SAN_IP:
                    ips.append(str(ipaddress.ip_address(d[a3:b3])))
    return {
        "cn": datos_sujeto.get(_CN, ""),
        "organizacion": datos_sujeto.get(_O, ""),
        "emisor": datos_emisor.get(_O) or datos_emisor.get(_CN, ""),
        "desde": _fecha(d, *desde),
        "hasta": _fecha(d, *hasta),
        "nombres": nombres,
        "ips": ips,
        "autofirmado": d[sujeto[1]:sujeto[2]] == d[emisor[1]:emisor[2]],
    }
