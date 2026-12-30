"""HTML sin sorpresas: todo se escapa salvo lo que ya salió de aquí."""

from __future__ import annotations

import html
import re
from collections.abc import Iterable, Iterator

from ..modelo import sin_controles

_SIN_CIERRE = {"meta", "link", "input"}
_WEB = re.compile(r"https?://[^\s\"<>]+\Z", re.I)


class Seguro(str):
    """HTML ya construido con `h`. Nunca se crea a partir de datos del objetivo."""


def _escapar(valor) -> str:
    return html.escape(sin_controles(str(valor)), quote=True)


def _aplanar(hijos: Iterable) -> Iterator:
    for hijo in hijos:
        if isinstance(hijo, str):
            yield hijo
        elif isinstance(hijo, Iterable):
            yield from _aplanar(hijo)
        elif hijo is not None and hijo is not False:
            yield hijo


def h(etiqueta: str, *hijos, **atributos) -> Seguro:
    """Un elemento. `class_` y `data_sev` se convierten en `class` y `data-sev`."""
    partes = [f"<{etiqueta}"]
    for nombre, valor in atributos.items():
        if valor is not None and valor is not False:
            nombre = nombre.rstrip("_").replace("_", "-")
            partes.append(f" {nombre}" if valor is True else f' {nombre}="{_escapar(valor)}"')
    partes.append(">")
    if etiqueta not in _SIN_CIERRE:
        partes += [hijo if isinstance(hijo, Seguro) else _escapar(hijo) for hijo in _aplanar(hijos)]
        partes.append(f"</{etiqueta}>")
    return Seguro("".join(partes))


def enlace(url: str, contenido=None) -> Seguro:
    """Enlace a una web. Lo que no sea http o https se queda en texto."""
    contenido = url if contenido is None else contenido
    if not _WEB.match(url):
        return h("span", contenido)
    return h("a", contenido, href=url, target="_blank", rel="noopener noreferrer")
