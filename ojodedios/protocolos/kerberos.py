"""Kerberos: con pedir la entrada de un usuario se sabe si existe y si su contraseña se puede adivinar sin entrar."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import UTC, datetime

from .ber import a_entero, entero, hijos, leer, octetos, secuencia, tlv

NO_EXISTE, FALTA_PROBAR, BLOQUEADO, CADUCADA, OTRO_REINO = 6, 25, 18, 23, 68
_PEDIR, _ENTRADA, _ERROR = 0x6A, 0x6B, 0x7E
RC4, AES128, AES256 = 23, 17, 18


@dataclass
class Respuesta:
    codigo: int = 0  # cero si entrega la entrada
    reino: str = ""
    hora: datetime | None = None
    resumen: str = ""  # lo cifrado con la contraseña del usuario, como lo piden john y hashcat


def _campo(n: int, contenido: bytes) -> bytes:
    return tlv(0xA0 | n, contenido)


def _texto(valor: str) -> bytes:
    return octetos(valor, 0x1B)


def _nombre(tipo: int, *partes: str) -> bytes:
    return secuencia(_campo(0, entero(tipo)), _campo(1, secuencia(*map(_texto, partes))))


def pedir_entrada(usuario: str, reino: str, cifrados: tuple[int, ...] = (RC4, AES256, AES128)) -> bytes:
    """Sin demostrar que se sabe la contraseña. No cuenta como un intento fallido."""
    cuerpo = secuencia(
        _campo(0, tlv(3, b"\0\x50\x80\0\0")), _campo(1, _nombre(1, usuario)), _campo(2, _texto(reino)), _campo(3, _nombre(2, "krbtgt", reino)),
        _campo(5, octetos("20370913024805Z", 0x18)), _campo(7, entero(secrets.randbits(31))), _campo(8, secuencia(*map(entero, cifrados))))
    return tlv(_PEDIR, secuencia(_campo(1, entero(5)), _campo(2, entero(10)), _campo(4, cuerpo)))


def leer_respuesta(datos: bytes, usuario: str = "") -> Respuesta:
    etiqueta, dentro, _ = leer(datos)
    if etiqueta not in (_ENTRADA, _ERROR):
        raise ValueError("no es Kerberos")
    campos = {e & 0x1F: leer(c) for e, c in hijos(leer(dentro)[1])}
    if etiqueta == _ERROR:
        hora = datetime.strptime(campos[4][1].decode("ascii", "replace"), "%Y%m%d%H%M%SZ").replace(tzinfo=UTC)
        return Respuesta(a_entero(campos[6][1]), campos[9][1].decode("utf-8", "replace") if 9 in campos else "", hora)
    reino = campos[3][1].decode("utf-8", "replace")
    cifrado = {e & 0x1F: leer(c)[1] for e, c in hijos(campos[6][1])}
    tipo, bruto = a_entero(cifrado[0]), cifrado[2]
    if tipo == RC4:
        resumen = f"$krb5asrep$23${usuario}@{reino}:{bruto[:16].hex()}${bruto[16:].hex()}"
    else:
        resumen = f"$krb5asrep${tipo}${usuario}${reino}${bruto[-12:].hex()}${bruto[:-12].hex()}"
    return Respuesta(0, reino, None, resumen)
