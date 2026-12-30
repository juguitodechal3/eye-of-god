"""MongoDB: preguntar qué bases tiene sin decir quién pregunta."""

from __future__ import annotations

import struct

_MENSAJE, _ANTIGUO, _RESPUESTA = 2013, 2004, 1


def documento(contenido: bytes) -> bytes:
    return struct.pack("<I", len(contenido) + 5) + contenido + b"\0"


def mensaje(cuerpo: bytes) -> bytes:
    cuerpo = struct.pack("<IB", 0, 0) + cuerpo
    return struct.pack("<4I", 16 + len(cuerpo), 0x1D0D, 0, _MENSAJE) + cuerpo


_LISTAR = b"\x10listDatabases\0\1\0\0\0\x08nameOnly\0\1"
LISTAR = mensaje(documento(_LISTAR + b"\x02$db\0\6\0\0\0admin\0"))
_CUERPO_ANTIGUO = struct.pack("<I", 0) + b"admin.$cmd\0" + struct.pack("<ii", 0, -1) + documento(_LISTAR)
LISTAR_ANTIGUO = struct.pack("<4I", 16 + len(_CUERPO_ANTIGUO), 0x1D0E, 0, _ANTIGUO) + _CUERPO_ANTIGUO  # el de antes de la versión 3.6


def leer(datos: bytes) -> dict:
    """El primer documento de una respuesta, sin su largo por delante."""
    codigo = struct.unpack_from("<I", datos, 12)[0]
    if codigo not in (_MENSAJE, _RESPUESTA):
        raise ValueError("no es MongoDB")
    return _documento(datos, 16 + (5 if codigo == _MENSAJE else 20))[0]


def _documento(datos: bytes, i: int, lista: bool = False) -> tuple[dict | list, int]:
    final, i = i + struct.unpack_from("<I", datos, i)[0], i + 4
    campos = {}
    while i < final - 1 and datos[i]:
        tipo, j = datos[i], datos.index(b"\0", i + 1)
        nombre, i = datos[i + 1:j].decode("utf-8", "replace"), j + 1
        campos[nombre], i = _valor(datos, i, tipo)
    return list(campos.values()) if lista else campos, final


def _valor(datos: bytes, i: int, tipo: int) -> tuple[object, int]:
    if tipo in (3, 4):
        return _documento(datos, i, tipo == 4)
    if tipo in (2, 0x0D, 0x0E):
        largo = struct.unpack_from("<I", datos, i)[0]
        return datos[i + 4:i + 3 + largo].decode("utf-8", "replace"), i + 4 + largo
    if tipo == 5:
        largo = struct.unpack_from("<I", datos, i)[0]
        return datos[i + 5:i + 5 + largo], i + 5 + largo
    if tipo in (6, 0x0A):
        return None, i
    formatos = {1: "<d", 0x10: "<i", 0x12: "<q", 9: "<q", 0x11: "<Q", 8: "<?", 7: "<12s", 0x13: "<16s"}
    if tipo not in formatos:
        raise ValueError("dato desconocido")
    return struct.unpack_from(formatos[tipo], datos, i)[0], i + struct.calcsize(formatos[tipo])
