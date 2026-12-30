"""Llamadas RPC de Sun: qué programas tiene un equipo y qué carpetas comparte por NFS."""

from __future__ import annotations

import struct

PORTMAP, NFS, MOUNTD = 100_000, 100_003, 100_005
NOMBRES = {PORTMAP: "portmapper", 100_001: "rstatd", 100_002: "rusersd", NFS: "nfs", 100_004: "ypserv", MOUNTD: "mountd", 100_007: "ypbind", 100_021: "nlockmgr",
           100_024: "status", 100_068: "cmsd", 100_083: "ttdbserverd", 100_227: "nfs_acl", 100_229: "metad", 391_002: "sgi_fam"}
_IDENT = 0x1D0D0E05


def llamar(programa: int, version: int, funcion: int) -> bytes:
    """Sin argumentos y sin decir quién llama."""
    return struct.pack(">10I", _IDENT, 0, 2, programa, version, funcion, 0, 0, 0, 0)


def leer_respuesta(datos: bytes) -> bytes:
    try:
        ident, tipo, aceptada, _, largo = struct.unpack_from(">5I", datos)
        resultado, = struct.unpack_from(">I", datos, 20 + largo)
    except struct.error as e:
        raise ValueError("respuesta RPC cortada") from e
    if (ident, tipo, aceptada, resultado) != (_IDENT, 1, 0, 0):
        raise ValueError("no es una respuesta RPC")
    return datos[24 + largo:]


def programas(datos: bytes) -> list[tuple[int, int, int, int]]:
    """[(programa, versión, 6 si es TCP o 17 si es UDP, puerto)] de lo que contesta el portmapper."""
    lista, i = [], 0
    while struct.unpack_from(">I", datos, i)[0] if len(datos) >= i + 4 else 0:
        if len(datos) < i + 20:
            break
        lista.append(struct.unpack_from(">4I", datos, i + 4))
        i += 20
    return lista


def carpetas(datos: bytes) -> list[tuple[str, list[str]]]:
    """[(carpeta, a quién se la deja)] de lo que contesta mountd. Sin nadie apuntado, a cualquiera."""
    i, lista = 0, []

    def numero() -> int:
        nonlocal i
        if len(datos) < i + 4:
            raise ValueError("respuesta cortada")
        i += 4
        return struct.unpack_from(">I", datos, i - 4)[0]

    def texto() -> str:
        nonlocal i
        largo = numero()
        if len(datos) < i + largo:
            raise ValueError("respuesta cortada")
        valor = datos[i:i + largo].decode("utf-8", "replace")
        i += largo + -largo % 4
        return valor
    while numero():
        carpeta, quienes = texto(), []
        while numero():
            quienes.append(texto())
        lista.append((carpeta, quienes))
    return lista
