"""Lo que se dibuja con letras fuera de la ventana: el nombre del programa y el retrato fijo de cada dios.

El retrato es una foto, sin halo, del que se mueve en la ventana (programa/web/dioses.js). Las hace taller/retratos.py.
"""

from __future__ import annotations

from functools import cache
from pathlib import Path
from typing import NamedTuple

NOMBRE = ["█▀▀ █ █ █▀▀   █▀█ █▀▀   █▀▀ █▀█ █▀▄",
          "█▀▀ ▀█▀ █▀▀   █ █ █▀▀   █ █ █ █ █ █",
          "▀▀▀  ▀  ▀▀▀   ▀▀▀ ▀     ▀▀▀ ▀▀▀ ▀▀ "]
ANCHO, ALTO = 44, 27  # de cada retrato, en letras
RETRATOS = Path(__file__).with_name("datos") / "retratos.txt"


class Retrato(NamedTuple):
    """Fila a fila, las letras y de qué color va cada una.

    Del 1 al 6, hueso cada vez más claro. 7 y 8, el color de la corona; a y b, el del ojo; c, d y e, el de la tormenta en el lado de la
    sombra; 9 y f, el de la señal rota. 0, nada.
    """
    letras: tuple[str, ...]
    tintas: tuple[str, ...]


@cache
def _retratos() -> dict[str, Retrato]:
    hojas = {}
    for hoja in RETRATOS.read_text(encoding="utf-8").split("\n\n"):
        cual, *filas = hoja.strip("\n").split("\n")
        hojas[cual] = Retrato(tuple(f[:ANCHO] for f in filas), tuple(f[ANCHO + 2:] for f in filas))
    return hojas


def retrato(cual: str) -> Retrato:
    return _retratos()[cual]
