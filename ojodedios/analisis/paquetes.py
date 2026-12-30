"""Los paquetes de npm con los que está hecho un código, sacados de lo que él mismo enseña."""

from __future__ import annotations

import re
from collections.abc import Iterable

_NOMBRE = re.compile(r"(?:@[a-z0-9][a-z0-9._-]{0,100}/)?[a-z0-9][a-z0-9._-]{0,200}", re.A)
_EN_MAPA = re.compile(r".*node_modules/((?:@[^/]+/)?[^/]+)/", re.S)  # el último: los de dentro cuelgan de los de fuera
_LISTA = re.compile(r"""\b(?:[dD]ev|[pP]eer|[oO]ptional)?[dD]ependencies"?\s{0,9}:\s{0,9}\{([^{}]{2,20000})\}""")
_PAR = re.compile(r"""(?:"([^"\s]{1,214})"|([\w$]{1,100}))\s{0,99}:\s{0,99}"([^"]{0,60})\"""")
_VERSION = re.compile(r"[\^~<>=v\d*]|latest$")  # lo demás no se busca en npm: file:, git+ssh:, workspace:…


def de_mapa(ficheros: Iterable[str]) -> set[str]:
    return {m[1] for f in ficheros if (m := _EN_MAPA.match(f)) and _NOMBRE.fullmatch(m[1])}


def de_texto(texto: str) -> set[str]:
    """Los de un package.json, esté suelto o metido dentro de otro código."""
    pares = (par for lista in _LISTA.findall(texto) for par in _PAR.findall(lista))
    return {nombre for entre_comillas, suelto, version in pares if _NOMBRE.fullmatch(nombre := entre_comillas or suelto) and _VERSION.match(version)}
