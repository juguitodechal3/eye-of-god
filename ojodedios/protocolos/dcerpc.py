"""RPC de Windows: por qué direcciones se llega a un equipo. Lo dice sin preguntar quién llama."""

from __future__ import annotations

import struct

_CABECERA = struct.Struct("<BBBBIHHI")
SALUDO = bytes.fromhex("05000b03100000004800000001000000b810b810000000000100000000000100c4fefc9960521b10bbcb00aa0021347a00000000045d888aeb1cc9119fe808002b10486002000000")
PREGUNTA = bytes.fromhex("050000031000000018000000020000000000000000000500")
_RESPUESTA, _ACEPTADO = 2, 12


def largo(cabecera: bytes) -> int:
    """Lo que ocupa el mensaje entero, según sus primeros dieciséis octetos."""
    version, _, _, _, _, total, _, _ = _CABECERA.unpack(cabecera)
    if version != 5 or total < 16:
        raise ValueError("no es RPC de Windows")
    return total


def aceptado(datos: bytes) -> bool:
    return datos[2] == _ACEPTADO


def direcciones(datos: bytes) -> list[str]:
    """Los nombres y las IP de todas sus redes."""
    if datos[2] != _RESPUESTA:
        raise ValueError("no contesta a eso")
    _, _, _, cuantos, _ = struct.unpack_from("<IIIHH", datos, 24)
    unidades = struct.unpack_from(f"<{min(cuantos, (len(datos) - 40) // 2)}H", datos, 40)
    vistas, i = [], 0
    while i < len(unidades) and unidades[i]:  # cada una: por qué protocolo se llega y adónde, acabado en cero
        j = i + 1
        while j < len(unidades) and unidades[j]:
            j += 1
        vistas.append("".join(map(chr, unidades[i + 1:j])))
        i = j + 1
    return list(dict.fromkeys(v for v in vistas if v))
