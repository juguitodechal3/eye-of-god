"""Si dos páginas dicen lo mismo, sin hacer caso a lo que cambia en cada visita."""

from __future__ import annotations

import html
import re
from collections import Counter
from collections.abc import Collection, Sequence
from dataclasses import dataclass, replace

from ..red import Respuesta

_OCULTO = re.compile(r"<(script|style|noscript|template)\b|<!--", re.I)
_CIERRES = {"": re.compile("-->")} | {t: re.compile(rf"</{t}\s*>", re.I) for t in ("script", "style", "noscript", "template")}
_ETIQUETA = re.compile(r"<[^<>]*>")
_PALABRA = re.compile(r"[^\W\d_]+")
PARECIDO = 0.9
_CIFRAS = re.compile(r"\d+(?:[.,]\d+)*")


def _a_la_vista(texto: str) -> str:
    """Sin etiquetas, guiones ni comentarios. Un cierre que no está se busca una sola vez: con miles de «<!--» sueltos no acabaría nunca."""
    trozos, desde, buscar, sin_cierre = [], 0, 0, set()
    while m := _OCULTO.search(texto, buscar):
        que = (m[1] or "").lower()
        if que not in sin_cierre and (cierre := _CIERRES[que].search(texto, m.end())):
            trozos.append(texto[desde:m.start()])
            desde = buscar = cierre.end()
        else:
            sin_cierre.add(que)
            buscar = m.end()
    return html.unescape(_ETIQUETA.sub(" ", " ".join([*trozos, texto[desde:]])))


def palabras(texto: str) -> list[str]:
    return [p.lower() for p in _PALABRA.findall(texto)]


def lo_dicho(r: Respuesta) -> set[str]:
    """Las palabras y las cifras que se ven, sin las cortas: con ellas se sabe si dos personas reciben lo mismo."""
    visto = _a_la_vista(r.texto)
    return {p for p in palabras(visto) if len(p) > 2} | {n for n in _CIFRAS.findall(visto) if len(n) > 1}


def ensena(r: Respuesta | None, eso: set[str]) -> bool:
    """¿Se abre y sale casi todo eso?"""
    return r is not None and r.estado == 200 and len(eso & lo_dicho(r)) >= PARECIDO * len(eso)


@dataclass(frozen=True)
class Pagina:
    """Lo que ve quien la abre: las palabras y cuántas veces sale cada una. Los números no cuentan."""
    estado: int
    destino: str
    veces: frozenset[tuple[str, int]]

    @classmethod
    def de(cls, r: Respuesta, mandado: str = "") -> "Pagina":
        """`mandado` es lo que se le ha enviado: muchas páginas lo repiten y eso no dice nada."""
        vistas = Counter(palabras(_a_la_vista(r.texto)))
        return cls(r.estado, re.sub(r"\d+", "#", r.destino), frozenset(vistas.items())).sin(palabras(mandado))

    def sin(self, sobran: Collection[str]) -> "Pagina":
        return replace(self, veces=frozenset((p, n) for p, n in self.veces if p not in sobran)) if sobran else self


def comun(paginas: Sequence[Pagina]) -> tuple[Pagina, set[str]]:
    """Lo que no cambia entre varias visitas a la misma página, y las palabras que bailan."""
    baila = {p for una in paginas for p, _ in una.veces.symmetric_difference(paginas[0].veces)}
    return paginas[0].sin(baila), baila
