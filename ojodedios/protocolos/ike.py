"""IKE, con lo que empieza una VPN IPsec: el saludo normal y el «agresivo», que se presenta antes de comprobar quién llama."""

from __future__ import annotations

import secrets
import struct

NORMAL, AGRESIVO = 2, 4
_SA, _CLAVE, _IDENTIDAD, _RESUMEN, _AZAR = 1, 4, 5, 8, 10
_CIFRADOS = ((5, 0), (7, 128), (7, 256), (1, 0))  # 3DES, AES y DES
_TV = 0x8000  # atributo con el valor puesto a continuación


def saludar(modo: int, galleta: bytes) -> bytes:
    """Con 1024 bits en el agresivo, que obliga a elegir de antemano: es lo que ofrecen los equipos que aún lo aceptan."""
    grupos = (2,) if modo == AGRESIVO else (2, 5, 14)
    opciones = [(cifrado, largo, resumen, grupo) for cifrado, largo in _CIFRADOS for resumen in (2, 1) for grupo in grupos]
    transformaciones = b""
    for i, (cifrado, largo, resumen, grupo) in enumerate(opciones, 1):
        atributos = struct.pack(">HH", _TV | 1, cifrado) + (struct.pack(">HH", _TV | 14, largo) if largo else b"")
        atributos += struct.pack(">8HI", _TV | 2, resumen, _TV | 3, 1, _TV | 4, grupo, _TV | 11, 1, 0x000C0004) + struct.pack(">I", 28_800)
        transformaciones += struct.pack(">BBHBBH", 3 if i < len(opciones) else 0, 0, 8 + len(atributos), i, 1, 0) + atributos
    propuesta = struct.pack(">BBHBBBB", 0, 0, 8 + len(transformaciones), 1, 1, 0, len(opciones)) + transformaciones
    cargas = [(_SA, struct.pack(">II", 1, 1) + propuesta)]
    if modo == AGRESIVO:
        cargas += [(_CLAVE, secrets.token_bytes(128)), (_AZAR, secrets.token_bytes(20)), (_IDENTIDAD, struct.pack(">BBH", 3, 17, 500) + b"vpn@localhost")]
    cuerpo = b"".join(struct.pack(">BBH", cargas[i + 1][0] if i + 1 < len(cargas) else 0, 0, 4 + len(c)) + c for i, (_, c) in enumerate(cargas))
    return galleta + bytes(8) + struct.pack(">BBBBII", _SA, 0x10, modo, 0, 0, 28 + len(cuerpo)) + cuerpo


def leer_respuesta(datos: bytes, galletas: tuple[bytes, ...]) -> tuple[int, str, bool]:
    """(modo en que contesta, cómo se presenta, si entrega el resumen de su clave compartida)."""
    if len(datos) < 28 or datos[:8] not in galletas or datos[17] not in (0x10, 0x20) or struct.unpack_from(">I", datos, 24)[0] > len(datos):
        raise ValueError("no es IKE")
    if not any(datos[8:16]) and datos[18] in (NORMAL, AGRESIVO):
        raise ValueError("es una pregunta, no una respuesta")
    siguiente, i, cargas = datos[16], 28, {}
    while siguiente and i + 4 <= len(datos):
        proxima, _, largo = struct.unpack_from(">BBH", datos, i)
        if largo < 4:
            break
        cargas[siguiente] = datos[i + 4:i + largo]
        siguiente, i = proxima, i + largo
    identidad, quien = cargas.get(_IDENTIDAD, b""), ""
    if len(identidad) > 4:
        quien = ".".join(map(str, identidad[4:8])) if identidad[0] == 1 else identidad[4:].decode("utf-8", "replace")
    return datos[18], quien, _RESUMEN in cargas
