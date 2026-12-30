"""La nota de un vector CVSS 3.1, con las cuentas de la norma."""

from __future__ import annotations

import re

_VECTOR = re.compile(r"CVSS:3\.[01]/AV:([NALP])/AC:([LH])/PR:([NLH])/UI:([NR])/S:([UC])/C:([NLH])/I:([NLH])/A:([NLH])$")
_DESDE = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_DIFICIL = {"L": 0.77, "H": 0.44}
_PERMISOS = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
_AYUDA = {"N": 0.85, "R": 0.62}
_DANO = {"H": 0.56, "L": 0.22, "N": 0.0}


def nota(vector: str) -> float | None:
    """De 0 a 10. Nada si no es un vector de esa versión."""
    if not (m := _VECTOR.match(vector)):
        return None
    desde, dificil, permisos, ayuda, sale, *danos = m.groups()
    dano = 1.0
    for d in danos:
        dano *= 1 - _DANO[d]
    dano = 1 - dano
    impacto = 6.42 * dano if sale == "U" else 7.52 * (dano - 0.029) - 3.25 * (dano - 0.02) ** 15
    if impacto <= 0:
        return 0.0
    facil = 8.22 * _DESDE[desde] * _DIFICIL[dificil] * _PERMISOS[sale][permisos] * _AYUDA[ayuda]
    return _hacia_arriba(min((impacto + facil) * (1.08 if sale == "C" else 1), 10))


def _hacia_arriba(n: float) -> float:
    """Al decimal de arriba, con enteros: así lo manda la norma para que a todos les salga lo mismo."""
    entero = round(n * 100_000)
    return entero / 100_000 if entero % 10_000 == 0 else (entero // 10_000 + 1) / 10
