"""ASN.1 en BER, lo justo para hablar con SNMP, LDAP y Kerberos.

Cada dato va como etiqueta, largo y contenido. Leer algo cortado o inventado da ValueError.
"""

from __future__ import annotations


def tlv(etiqueta: int, contenido: bytes) -> bytes:
    n = len(contenido)
    if n < 128:
        return bytes([etiqueta, n]) + contenido
    largo = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([etiqueta, 0x80 | len(largo)]) + largo + contenido


def entero(n: int, etiqueta: int = 2) -> bytes:
    return tlv(etiqueta, n.to_bytes(n.bit_length() // 8 + 1, "big", signed=True))


def octetos(datos: bytes | str, etiqueta: int = 4) -> bytes:
    return tlv(etiqueta, datos.encode() if isinstance(datos, str) else datos)


def secuencia(*partes: bytes, etiqueta: int = 0x30) -> bytes:
    return tlv(etiqueta, b"".join(partes))


def oid(texto: str) -> bytes:
    primero, segundo, *resto = map(int, texto.split("."))
    contenido = b""
    for n in (primero * 40 + segundo, *resto):
        trozo = bytes([n & 0x7F])
        while n := n >> 7:
            trozo = bytes([0x80 | n & 0x7F]) + trozo
        contenido += trozo
    return tlv(6, contenido)


def leer(datos: bytes) -> tuple[int, bytes, bytes]:
    """(etiqueta, contenido, lo que viene después)."""
    if len(datos) < 2:
        raise ValueError("dato cortado")
    etiqueta, largo, i = datos[0], datos[1], 2
    if largo == 0x80:
        raise ValueError("largo sin decir")
    if largo > 0x80:
        i = 2 + (largo & 0x7F)
        largo = int.from_bytes(datos[2:i], "big")
    if len(datos) < i + largo:
        raise ValueError("dato cortado")
    return etiqueta, datos[i:i + largo], datos[i + largo:]


def hijos(contenido: bytes) -> list[tuple[int, bytes]]:
    partes = []
    while contenido:
        etiqueta, dentro, contenido = leer(contenido)
        partes.append((etiqueta, dentro))
    return partes


def a_entero(contenido: bytes) -> int:
    return int.from_bytes(contenido, "big", signed=True)


def a_oid(contenido: bytes) -> str:
    numeros, n = [], 0
    for b in contenido:
        n = n << 7 | b & 0x7F
        if not b & 0x80:
            numeros.append(n)
            n = 0
    if not numeros:
        raise ValueError("identificador vacío")
    primero = min(numeros[0] // 40, 2)
    return ".".join(map(str, (primero, numeros[0] - primero * 40, *numeros[1:])))
