"""Huellas para reconocer páginas e iconos repetidos."""

from __future__ import annotations

import base64
import hashlib
import re


def murmur3(datos: bytes, semilla: int = 0) -> int:
    """MurmurHash3 x86 de 32 bits con signo: el que usa Shodan para los favicons."""
    def rotar(x: int, r: int) -> int:
        return ((x << r) | (x >> (32 - r))) & 0xFFFFFFFF

    h, c1, c2 = semilla, 0xCC9E2D51, 0x1B873593
    completos = len(datos) & ~3
    for i in range(0, completos, 4):
        k = int.from_bytes(datos[i:i + 4], "little") * c1 & 0xFFFFFFFF
        h ^= rotar(k, 15) * c2 & 0xFFFFFFFF
        h = (rotar(h, 13) * 5 + 0xE6546B64) & 0xFFFFFFFF
    if cola := datos[completos:]:
        k = int.from_bytes(cola, "little") * c1 & 0xFFFFFFFF
        h ^= rotar(k, 15) * c2 & 0xFFFFFFFF
    h ^= len(datos)
    for multiplicador, r in ((0x85EBCA6B, 16), (0xC2B2AE35, 13), (1, 16)):
        h = (h ^ (h >> r)) * multiplicador & 0xFFFFFFFF
    return h - 2**32 if h & 0x80000000 else h


def huella_favicon(datos: bytes) -> int:
    return murmur3(base64.encodebytes(datos))


_VARIABLE = re.compile(r"[0-9a-f]{8,}|[A-Za-z0-9+/_-]{24,}={0,2}|\d+", re.I)


def sin_nombre(texto: str, host: str) -> str:
    """Quita el nombre del sitio, pero solo si es él: «i.acme.com» también es el final de «api.acme.com»."""
    return re.sub(rf"(?<![\w-]){re.escape(host)}(?![\w-])", "", texto, flags=re.I) if host else texto


def huella_cuerpo(texto: str, host: str = "") -> str:
    """Resumen que ignora el nombre del host, los números y los tokens."""
    texto = sin_nombre(texto, host)
    return hashlib.sha1(re.sub(r"\s+", " ", _VARIABLE.sub("#", texto)).encode()).hexdigest()[:16]
