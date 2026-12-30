"""SMB, las carpetas compartidas de Windows: lo que se cuenta antes de entrar."""

from __future__ import annotations

import struct

from . import ntlm

DIALECTOS = {0x0202: "2.0.2", 0x0210: "2.1", 0x0300: "3.0", 0x0302: "3.0.2", 0x0311: "3.1.1", 0x02FF: "2"}
_FIRMA, _FIRMA_1 = b"\xfeSMB", b"\xffSMB"
_NEGOCIAR, _PRESENTARSE = 0, 1


def _nombre_netbios(nombre: str, clase: int) -> bytes:
    """Cada octeto se escribe con dos letras."""
    return b"\x20" + bytes(0x41 + n for b in nombre.ljust(15).encode() + bytes([clase]) for n in (b >> 4, b & 15)) + b"\0"


_LLAMADA = _nombre_netbios("*SMBSERVER", 0x20) + _nombre_netbios("EYEOFGOD", 0)
SESION = b"\x81\0" + struct.pack(">H", len(_LLAMADA)) + _LLAMADA  # por el puerto 139 hay que llamar antes de hablar


def _marco(mensaje: bytes) -> bytes:
    return struct.pack(">I", len(mensaje)) + mensaje


def _cabecera(orden: int, numero: int) -> bytes:
    return _FIRMA + struct.pack("<HHIHHIIQIIQ", 64, 1, 0, orden, 31, 0, 0, numero, 0, 0, 0) + bytes(16)


def negociar() -> bytes:
    ofrece = (0x0202, 0x0210, 0x0300, 0x0302)
    return _marco(_cabecera(_NEGOCIAR, 0) + struct.pack("<HHHHI", 36, len(ofrece), 1, 0, 0x7F) + b"EyeOfGodEyeOfGod" + bytes(8) + struct.pack(f"<{len(ofrece)}H", *ofrece))


def leer_negociacion(datos: bytes) -> dict:
    if datos[:4] != _FIRMA or len(datos) < 64 + 64:
        raise ValueError("no es SMB 2")
    modo, dialecto = struct.unpack_from("<HH", datos, 66)
    ticks = struct.unpack_from("<Q", datos, 64 + 40)[0]
    ficha = {"dialecto": DIALECTOS.get(dialecto, f"{dialecto:#06x}"), "firma": bool(modo & 2)}
    if ticks:
        try:
            ficha["hora"] = ntlm.hora_de_windows(ticks)
        except OverflowError as e:
            raise ValueError("hora imposible") from e
    return ficha


def presentarse() -> bytes:
    """Empieza a identificarse. No hace falta seguir: en la respuesta ya dice cómo se llama."""
    return _marco(_cabecera(_PRESENTARSE, 1) + struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(ntlm.PREGUNTA), 0) + ntlm.PREGUNTA)


def negociar_antiguo() -> bytes:
    """Ofrece solo la versión 1, la de WannaCry. Quien la tenga apagada cuelga."""
    dialecto = b"\2NT LM 0.12\0"
    return _marco(_FIRMA_1 + b"\x72" + bytes(4) + b"\x18" + struct.pack("<H", 0xC853) + bytes(12) + struct.pack("<HHHH", 0, 0xFEFF, 0, 0) + b"\0" + struct.pack("<H", len(dialecto)) + dialecto)


def acepta_antiguo(datos: bytes) -> bool:
    return datos[:5] == _FIRMA_1 + b"\x72" and len(datos) > 36 and datos[32] > 0 and datos[33:35] != b"\xff\xff"
