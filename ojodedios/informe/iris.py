"""El ojo del informe: cada fibra del iris es un host del objetivo y, en el centro, el dios que mira."""

from __future__ import annotations

from itertools import groupby
from math import cos, pi, sin, sqrt

from ..arte import Retrato
from ..modelo import cuenta
from ..prioridad import Activo
from .marcado import Seguro, h
from .texto import fallos_de, frase

EXTERIOR, INTERIOR = 100, 64
MAXIMO = 180  # más fibras no se distinguen
SEPARACION = 0.02
PLENO = 100  # puntos de un fallo crítico confirmado: la fibra llega al borde
LETRA = 2.2  # ancho de cada letra del dibujo; de alto, el doble


def _sector(interior: float, exterior: float, desde: float, hasta: float) -> str:
    def punto(radio: float, angulo: float) -> str:
        return f"{radio * cos(angulo):.2f} {radio * sin(angulo):.2f}"
    largo = int(hasta - desde > pi)
    return (f"M{punto(exterior, desde)}A{exterior:.2f} {exterior:.2f} 0 {largo} 1 {punto(exterior, hasta)}"
            f"L{punto(interior, hasta)}A{interior:.2f} {interior:.2f} 0 {largo} 0 {punto(interior, desde)}Z")


def _dios(retrato: Retrato) -> Seguro:
    """Letra a letra. Cada tramo lleva puesto su ancho: así encaja con cualquier tipo de letra."""
    izquierda, arriba = -len(retrato.letras[0]) * LETRA / 2, -len(retrato.letras) * LETRA
    trozos = []
    for fila, (letras, tintas) in enumerate(zip(*retrato)):
        i = 0
        for tinta, grupo in groupby(tintas):
            n = len(list(grupo))
            if tinta != "0":
                trozos.append(h("text", letras[i:i + n], x=f"{izquierda + i * LETRA:.1f}", y=f"{arriba + (2 * fila + 1.5) * LETRA:.1f}", textLength=f"{n * LETRA:.1f}", class_=f"t{tinta}"))
            i += n
    return h("g", trozos, class_="retrato", aria_hidden="true")


def iris(activos: list[Activo], anclas: dict[str, str], retrato: Retrato) -> Seguro:
    """Fibras en el sentido del reloj, por interés: su largo es el interés; su color, el peor fallo."""
    visibles = activos[:MAXIMO]
    paso = 2 * pi / max(1, len(visibles))
    huecos, fibras = [], []
    for i, a in enumerate(visibles):
        desde = -pi / 2 + i * paso
        hasta = desde + paso - min(SEPARACION, paso / 4)
        largo = max(0.12, min(1, sqrt(a.puntos / PLENO)))
        huecos.append(h("path", d=_sector(INTERIOR, EXTERIOR, desde, hasta), class_="hueco"))
        fibra = h("path", h("title", f"{a.host}: {fallos_de(a, 2) or frase(a.senales[:2]) or 'nada llamativo'}"),
                  d=_sector(INTERIOR, INTERIOR + (EXTERIOR - INTERIOR) * largo, desde, hasta), class_=f"fibra {a.severidad}".strip())
        fibras.append(h("a", fibra, href=f"#{anclas[a.host]}", tabindex="-1") if a.host in anclas else fibra)
    graves = sum(a.severidad in ("critica", "alta") for a in activos)
    return h("svg", h("g", huecos), h("g", fibras, class_="fibras"), _dios(retrato), viewBox="-102 -102 204 204", role="img",
             aria_label=f"{cuenta(len(activos), 'host', 'hosts')}, {graves} con fallos críticos o altos. El detalle está en la lista «Por dónde empezar».")
