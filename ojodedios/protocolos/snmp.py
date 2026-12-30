"""SNMP versión 2c: leer valores con una «comunidad», que es a la vez usuario y contraseña."""

from __future__ import annotations

from .ber import a_entero, a_oid, entero, hijos, leer, octetos, oid, secuencia, tlv

DESCRIPCION = "1.3.6.1.2.1.1.1.0"
UNO, SIGUIENTES = 0xA0, 0xA5  # pedir un valor, o los que le siguen
_IDENT = 0x1D0D
# En la versión 3 hay que preguntar primero al servidor quién es: contesta aunque no se tenga cuenta.
DESCUBRIR = secuencia(
    entero(3), secuencia(entero(_IDENT), entero(65_507), octetos(b"\x04"), entero(3)),
    octetos(secuencia(octetos(b""), entero(0), entero(0), octetos(b""), octetos(b""), octetos(b""))),
    secuencia(octetos(b""), octetos(b""), secuencia(entero(_IDENT), entero(0), entero(0), secuencia(), etiqueta=UNO)))


def pedir(comunidad: str, desde: str = DESCRIPCION, tipo: int = UNO, cuantos: int = 0) -> bytes:
    valores = secuencia(secuencia(oid(desde), tlv(5, b"")))
    return secuencia(entero(1), octetos(comunidad), secuencia(entero(_IDENT), entero(0), entero(cuantos), valores, etiqueta=tipo))


def leer_respuesta(datos: bytes) -> tuple[int, str, list[tuple[str, str]]]:
    """(versión, comunidad, [(identificador, valor)])."""
    partes = hijos(leer(datos)[1])
    if len(partes) < 3:
        raise ValueError("no es SNMP")
    version = a_entero(partes[0][1])
    if version == 3 and [etiqueta for etiqueta, _ in hijos(partes[3][1])][2:] == [0xA8]:
        return 3, "", []
    if version not in (0, 1) or partes[2][0] != 0xA2:
        raise ValueError("no es una respuesta SNMP")
    _, (_, error), _, (_, lista) = hijos(partes[2][1])
    valores = []
    for _, pareja in hijos(lista) if not a_entero(error) else ():
        (_, nombre), (tipo, valor) = hijos(pareja)
        if tipo < 0x80:  # los demás dicen que ahí no hay nada
            valores.append((a_oid(nombre), _texto(tipo, valor)))
    return version + 1, partes[1][1].decode("latin-1"), valores


def _texto(tipo: int, valor: bytes) -> str:
    if tipo == 4:
        texto = valor.rstrip(b"\0").decode("utf-8", "replace")
        return texto if texto.isprintable() or "\n" in texto else valor.hex(":")
    if tipo == 6:
        return a_oid(valor)
    if tipo == 0x40 and len(valor) == 4:
        return ".".join(map(str, valor))
    return str(int.from_bytes(valor, "big", signed=tipo == 2)) if valor else ""
