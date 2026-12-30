"""LDAP: lo que un directorio enseña a quien no ha dicho quién es."""

from __future__ import annotations

from collections.abc import Iterable

from .ber import a_entero, entero, hijos, leer, octetos, secuencia, tlv

BASE, NIVEL, TODO = 0, 1, 2  # la entrada, las que cuelgan de ella o todas las de debajo
_ENTRADA, _FIN = 0x64, 0x65
_A_PAGINAS = "1.2.840.113556.1.4.319"


def presente(atributo: str) -> bytes:
    return octetos(atributo, 0x87)


def es(atributo: str, valor: str) -> bytes:
    return secuencia(octetos(atributo), octetos(valor), etiqueta=0xA3)


def alguno(*filtros: bytes) -> bytes:
    return secuencia(*filtros, etiqueta=0xA1)


def buscar(base: str = "", ambito: int = BASE, filtro: bytes = presente("objectClass"), atributos: Iterable[str] = (), maximo: int = 0, ident: int = 1,
           pagina: int = 0, marca: bytes = b"") -> bytes:
    """Sin argumentos, pide la ficha del propio servidor. Con `pagina`, de tantas en tantas: `marca` dice por dónde va."""
    control = tlv(0xA0, secuencia(octetos(_A_PAGINAS), octetos(secuencia(entero(pagina), octetos(marca))))) if pagina else b""
    return secuencia(entero(ident), secuencia(
        octetos(base), entero(ambito, 0x0A), entero(0, 0x0A), entero(maximo), entero(15), tlv(1, b"\0"), filtro,
        secuencia(*map(octetos, atributos)), etiqueta=0x63), control)


def marca_de(datos: bytes) -> bytes:
    """Por dónde seguir pidiendo, según el final de una página. Vacía si era la última."""
    i = datos.find(_A_PAGINAS.encode())
    if i < 0:
        return b""
    try:
        etiqueta, valor, resto = leer(datos[i + len(_A_PAGINAS):])
        if etiqueta == 1:  # si es obligatorio, que puede venir antes
            valor = leer(resto)[1]
        return hijos(leer(valor)[1])[1][1]
    except (ValueError, IndexError):
        return b""


def entradas(datos: bytes) -> tuple[list[tuple[str, dict[str, list[str]]]], int | None, bytes]:
    """([(dónde está, atributos)], código del final si ha llegado, lo que falta por completar)."""
    vistas, codigo = [], None
    while datos and codigo is None:
        try:
            etiqueta, mensaje, resto = leer(datos)
        except ValueError:
            break  # aún no ha llegado entero
        partes = hijos(mensaje)
        if etiqueta != 0x30 or len(partes) < 2:
            raise ValueError("no es LDAP")
        datos = resto
        if partes[1][0] == _ENTRADA:
            (_, nombre), (_, lista) = hijos(partes[1][1])
            atributos = {}
            for _, atributo in hijos(lista):
                (_, tipo), (_, valores) = hijos(atributo)
                atributos[tipo.decode("utf-8", "replace")] = [v.decode("utf-8", "replace") for _, v in hijos(valores)]
            vistas.append((nombre.decode("utf-8", "replace"), atributos))
        elif partes[1][0] == _FIN:
            codigo = a_entero(hijos(partes[1][1])[0][1])
    return vistas, codigo, datos


def dominio(donde: str) -> str:
    """«DC=olimpo,DC=htb» es olimpo.htb."""
    return ".".join(p[3:] for p in donde.split(",") if p[:3].upper() == "DC=").lower()
