"""NTLM: al empezar a identificarse, un Windows dice quién es antes de saber quién llama."""

from __future__ import annotations

import struct
from datetime import UTC, datetime, timedelta

_FIRMA = b"NTLMSSP\0"
_VERSION = b"\x0a\0\x63\x45\0\0\0\x0f"
_MARCAS = 0xA2888205  # unicode, dime el destino, seguridad ampliada, ficha del destino y versión
PREGUNTA = _FIRMA + struct.pack("<II", 1, _MARCAS) + bytes(16) + _VERSION
_CAMPOS = {1: "equipo", 2: "grupo", 3: "nombre", 4: "dominio", 5: "bosque"}
_HORA = 7
# Por el número de compilación: el sistema de escritorio y el de servidor que lo comparten.
_SISTEMAS = {2600: "Windows XP", 3790: "Windows Server 2003", 6000: "Windows Vista", 6001: "Windows Server 2008", 6002: "Windows Server 2008 SP2", 6003: "Windows Server 2008 SP2",
             7600: "Windows 7 o Server 2008 R2", 7601: "Windows 7 SP1 o Server 2008 R2 SP1", 9200: "Windows 8 o Server 2012", 9600: "Windows 8.1 o Server 2012 R2",
             10240: "Windows 10", 10586: "Windows 10", 14393: "Windows 10 (1607) o Server 2016", 15063: "Windows 10 (1703)", 16299: "Windows 10 (1709)", 17134: "Windows 10 (1803)",
             17763: "Windows 10 (1809) o Server 2019", 18362: "Windows 10 (1903)", 18363: "Windows 10 (1909)", 19041: "Windows 10 (2004)", 19042: "Windows 10 (20H2)",
             19043: "Windows 10 (21H1)", 19044: "Windows 10 (21H2)", 19045: "Windows 10 (22H2)", 20348: "Windows Server 2022", 22000: "Windows 11 (21H2)", 22621: "Windows 11 (22H2)",
             22631: "Windows 11 (23H2)", 25398: "Windows Server 23H2", 26100: "Windows 11 (24H2) o Server 2025", 26200: "Windows 11 (25H2)"}


def hora_de_windows(ticks: int) -> datetime:
    """Cuentan décimas de microsegundo desde 1601."""
    return datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=ticks // 10)


def leer_reto(datos: bytes) -> dict:
    """Lo que el servidor cuenta de sí mismo, esté donde esté dentro de la respuesta."""
    i = datos.find(_FIRMA + b"\2\0\0\0")
    if i < 0:
        raise ValueError("no hay un reto NTLM")
    datos = datos[i:]
    ficha: dict = {}
    try:
        largo, _, j = struct.unpack_from("<HHI", datos, 40)
        final = j + largo
        while j + 4 <= min(final, len(datos)):
            tipo, n = struct.unpack_from("<HH", datos, j)
            valor, j = datos[j + 4:j + 4 + n], j + 4 + n
            if tipo in _CAMPOS and valor:
                ficha[_CAMPOS[tipo]] = valor.decode("utf-16-le", "replace")
            elif tipo == _HORA and n == 8:
                ficha["hora"] = hora_de_windows(int.from_bytes(valor, "little"))
            elif not tipo:
                break
        mayor, menor, compilacion = struct.unpack_from("<BBH", datos, 48)
    except (struct.error, OverflowError) as e:
        raise ValueError("reto NTLM cortado") from e
    if compilacion == 0 and (mayor, menor) == (6, 1):
        ficha["sistema"] = "Samba"  # es la versión que se inventa
    elif compilacion not in (0, 0xFFFF):
        ficha["sistema"] = _SISTEMAS.get(compilacion, f"Windows {mayor}.{menor}") + f", compilación {compilacion}"
    return ficha
