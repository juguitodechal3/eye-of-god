"""Talla «Lapidaria», la letra de los titulares, y la deja en ojodedios/informe/lapidaria.woff:  python3 taller/letra.py

Sale de las inscripciones griegas: trazos de un solo grueso que se abren al acabar, como los deja el cincel, la A con el travesaño
quebrado y los puntos en rombo. No tiene minúsculas: en su sitio van mayúsculas más bajas y con el mismo peso. Cada letra se
describe por el eje de sus trazos; el grueso, los remates y los blancos entre letras los pone el programa.
"""

from __future__ import annotations

import struct
import sys
import unicodedata
import zlib
from functools import cache
from math import cos, hypot, log2, pi, radians, sin
from pathlib import Path

DESTINO = Path(__file__).resolve().parent.parent / "ojodedios" / "informe" / "lapidaria.woff"
CUERPO, SUBE, BAJA = 1000, 930, 250  # el cuadrado de cada letra; lo que hay por encima y por debajo de la línea
ALTAS, BAJAS = 700, 566  # la altura de las mayúsculas y la de las que hacen de minúsculas
ABRE, CINTURA, HUECO = 0.13, 0.07, 9  # cuánto se ensancha un trazo al acabar, cuánto adelgaza en medio y cuánto se hunde el corte
ENTRE, HONDO, MINIMO, ESPACIO = 128, 150, 46, 236  # blanco entre dos letras rectas, hasta dónde cuenta un entrante, lo más que se acercan, y entre palabras


# ---- el cincel -------------------------------------------------------------------------------------------------------------------

def _derivada(f, t, h=1e-4):
    (x0, y0), (x1, y1) = f(t - h), f(t + h)
    return x1 - x0, y1 - y0


def _cruce(p, u, q, v):
    """Donde se encuentran las tangentes de dos puntos seguidos. Si van casi a la par, a mitad de camino."""
    fuera = u[0] * v[1] - u[1] * v[0]
    if abs(fuera) > 1e-3 * hypot(*u) * hypot(*v):
        s = ((q[0] - p[0]) * v[1] - (q[1] - p[1]) * v[0]) / fuera
        r = ((q[0] - p[0]) * u[1] - (q[1] - p[1]) * u[0]) / fuera
        if s > 0 > r:
            return p[0] + u[0] * s, p[1] + u[1] * s
    return (p[0] + q[0]) / 2, (p[1] + q[1]) / 2


class Cincel:
    """Talla una letra. Las x se dan como en una mayúscula y se estrechan solas; las y, sobre `alto`."""

    def __init__(self, alto: float = ALTAS, ancho: float = 1.0, grueso: float = 98):
        self.alto, self.ancho, self.grueso, self.barra = alto, ancho, grueso, grueso * 0.84  # lo tumbado, más fino: así se ve igual
        self.arriba, self.abajo, self.medio = alto - self.barra / 2, self.barra / 2, alto * 0.525
        self.contornos: list[list[tuple[float, float, bool]]] = []

    def _anadir(self, puntos) -> None:
        area = sum(x0 * y1 - x1 * y0 for (x0, y0, _), (x1, y1, _) in zip(puntos, puntos[1:] + puntos[:1]))
        self.contornos.append(puntos if area < 0 else puntos[::-1])  # todos hacia el mismo lado: donde se pisan, se suman

    def recta(self, x0, y0, x1, y1, grueso=1.0, abre=(1, 1), corte="h"):
        """Un trazo recto. `abre` dice cómo acaba cada punta: 1 si se abre y se hunde, 2 si se abre y nada más, porque sale de ahí otro trazo, y 0 si
        queda dentro de otro. `corte` dice por dónde se corta: «h» a ras de línea, «v» a plomo, «x» a escuadra."""
        x0, x1 = x0 * self.ancho, x1 * self.ancho
        largo = hypot(x1 - x0, y1 - y0)
        dx, dy = (x1 - x0) / largo, (y1 - y0) / largo
        medio = grueso * self.grueso / 2
        puntas = [medio * (1 + ABRE * min(a, 1)) for a in abre]

        def esquina(punta, lado):
            x, y, w = (x0, y0, puntas[0] * lado) if punta == 0 else (x1, y1, puntas[1] * lado)
            corre = {"h": lambda: -dx * w / dy, "v": lambda: dy * w / dx, "x": lambda: 0}[corte]()  # lo que falta hasta la línea del corte
            return x - dy * w + dx * corre, y + dx * w + dy * corre

        def lado(cual):
            control = 2 * medio * (1 - CINTURA) - (puntas[0] + puntas[1]) / 2
            return (x0 + x1) / 2 - dy * control * cual, (y0 + y1) / 2 + dx * control * cual

        a0, a1, b1, b0 = esquina(0, 1), esquina(1, 1), esquina(1, -1), esquina(0, -1)
        hunde = [HUECO * 2 * (a == 1) for a in abre]
        self._anadir([(*a0, True), (*lado(1), False), (*a1, True), ((a1[0] + b1[0]) / 2 - dx * hunde[1], (a1[1] + b1[1]) / 2 - dy * hunde[1], False),
                      (*b1, True), (*lado(-1), False), (*b0, True), ((a0[0] + b0[0]) / 2 + dx * hunde[0], (a0[1] + b0[1]) / 2 + dy * hunde[0], False)])

    def asta(self, x, y0=0.0, y1=None, grueso=1.0, abre=(1, 1)):
        self.recta(x, y0, x, self.alto if y1 is None else y1, grueso, abre)

    def brazo(self, y, x0, x1, grueso=0.84, abre=(0, 1)):
        self.recta(x0, y, x1, y, grueso, abre, "v")

    def _borde(self, eje, grueso, lado, tramos):
        def borde(t):
            (x, y), (dx, dy) = eje(t), _derivada(eje, t)
            w = grueso(t) / 2 * lado / hypot(dx, dy)
            return x - dy * w, y + dx * w
        puntos = [(borde(t), _derivada(borde, t)) for t in (i / tramos for i in range(tramos + 1))]
        sale = [(*puntos[0][0], True)]
        for (p, u), (q, v) in zip(puntos, puntos[1:]):
            sale += [(*_cruce(p, u, q, v), False), (*q, True)]
        return sale

    def _curvo(self, eje, grueso, tramos, abre=(1, 1)):
        a, b = self._borde(eje, grueso, 1, tramos), self._borde(eje, grueso, -1, tramos)[::-1]
        def tapa(p, q, t, hacia, cuanto):
            dx, dy = _derivada(eje, t)
            k = HUECO * 2 * cuanto * hacia / hypot(dx, dy)
            return (p[0] + q[0]) / 2 + dx * k, (p[1] + q[1]) / 2 + dy * k, False
        self._anadir([*a, tapa(a[-1], b[0], 1, -1, abre[1]), *b, tapa(b[-1], a[0], 0, 1, abre[0])])

    def arco(self, cx, cy, rx, ry, desde, hasta, abre=(1, 1), grueso=1.0):
        """Un trozo de elipse, en grados: 0 a la derecha, 90 arriba."""
        cx, rx = cx * self.ancho, rx * self.ancho
        angulo = lambda t: radians(desde + (hasta - desde) * t)
        def ancho(t):
            punta = max(abre[0] * max(0, 1 - t / 0.3), abre[1] * max(0, 1 - (1 - t) / 0.3)) ** 2
            return grueso * (self.grueso * 1.03 * cos(angulo(t)) ** 2 + self.barra * sin(angulo(t)) ** 2) * (1 + ABRE * 1.7 * punta)
        self._curvo(lambda t: (cx + rx * cos(angulo(t)), cy + ry * sin(angulo(t))), ancho, max(2, round(abs(hasta - desde) / 30)), abre)

    def aro(self, cx, cy, rx, ry, grueso=1.0):
        cx, rx = cx * self.ancho, rx * self.ancho
        eje = lambda t: (cx + rx * cos(2 * pi * t), cy + ry * sin(2 * pi * t))
        ancho = lambda t: grueso * (self.grueso * 1.03 * cos(2 * pi * t) ** 2 + self.barra * sin(2 * pi * t) ** 2)
        self._anadir(self._borde(eje, ancho, -1, 12)[:-1])
        dentro = self._borde(eje, ancho, 1, 12)[:-1]
        self._anadir(dentro)
        self.contornos[-1].reverse()

    def pluma(self, *nodos, gruesos, abre=(1, 1)):
        """Un trazo que pasa por `nodos`: el primero (x, y) y los demás (x, y del tirador que sale, x, y del que llega, x, y)."""
        k = self.ancho
        partes, (x, y) = [], (nodos[0][0] * k, nodos[0][1])
        for a, b, c, d, u, v in nodos[1:]:
            partes.append(((x, y), (a * k, b), (c * k, d), (u * k, v)))
            x, y = u * k, v
        n = len(partes)
        def eje(t):
            i = min(n - 1, max(0, int(t * n)))
            s = t * n - i
            r = 1 - s
            return tuple(r ** 3 * a + 3 * r * r * s * b + 3 * r * s * s * c + s ** 3 * d for a, b, c, d in zip(*partes[i]))
        def grueso(t):
            i = min(n - 1, max(0, int(t * n)))
            s = min(1, max(0, t * n - i))
            s = s * s * (3 - 2 * s)
            return self.grueso * (gruesos[i] * (1 - s) + gruesos[i + 1] * s)
        self._curvo(eje, grueso, n * 4, abre)

    def rombo(self, x, y, medio=74):
        x *= self.ancho
        esquinas = [(x, y + medio), (x + medio, y), (x, y - medio), (x - medio, y)]
        self._anadir([p for (a, b), (c, d) in zip(esquinas, esquinas[1:] + esquinas[:1]) for p in ((a, b, True), ((a + c) / 2 * 0.9 + x * 0.1, (b + d) / 2 * 0.9 + y * 0.1, False))])


# ---- las letras ------------------------------------------------------------------------------------------------------------------

TALLAS = {}


def talla(letras):
    return lambda hacer: TALLAS.update(dict.fromkeys(letras, hacer)) or hacer


@talla("AΑ")
def _(c):
    y = c.alto * 0.36
    c.recta(0, 0, 208, c.alto, abre=(1, 0))
    c.recta(424, 0, 216, c.alto, abre=(1, 0))
    c.recta(72, y, 212, y - c.alto * 0.13, 0.66, (0, 0), "v")
    c.recta(212, y - c.alto * 0.13, 352, y, 0.66, (0, 0), "v")


@talla("BΒ")
def _(c):
    c.asta(0, abre=(2, 2))
    m, a, b = c.medio, c.arriba, c.abajo
    c.pluma((0, a), (60, a, 90, a, 130, a), (215, a, 262, a - 40, 262, (a + m) / 2), (262, m + 40, 215, m, 130, m), (90, m, 60, m, 0, m), gruesos=(0.84, 0.84, 1, 0.8, 0.8), abre=(0, 0))
    c.pluma((0, m), (60, m, 100, m, 140, m), (240, m, 296, m - 50, 296, (m + b) / 2), (296, b + 50, 240, b, 140, b), (90, b, 60, b, 0, b), gruesos=(0.8, 0.8, 1.03, 0.84, 0.84), abre=(0, 0))


@talla("C")
def _(c):
    c.arco(0, c.alto / 2, 262, c.alto / 2 + 10 - c.barra / 2, 49, 311)


@talla("D")
def _(c):
    c.asta(0, abre=(2, 2))
    a, b, m = c.arriba, c.abajo, c.alto / 2
    c.pluma((0, a), (40, a, 70, a, 110, a), (280, a, 372, a - c.alto * 0.16, 372, m), (372, b + c.alto * 0.16, 280, b, 110, b), (70, b, 40, b, 0, b), gruesos=(0.84, 0.84, 1.03, 0.84, 0.84), abre=(0, 0))


@talla("EΕ")
def _(c):
    c.asta(0, abre=(2, 2))
    c.brazo(c.arriba, 0, 268)
    c.brazo(c.medio, 0, 206, 0.8)
    c.brazo(c.abajo, 0, 280)


@talla("F")
def _(c):
    c.asta(0, abre=(1, 2))
    c.brazo(c.arriba, 0, 270)
    c.brazo(c.alto * 0.49, 0, 206, 0.8)


@talla("G")
def _(c):
    c.arco(0, c.alto / 2, 262, c.alto / 2 + 10 - c.barra / 2, 49, 327, (1, 0))
    c.asta(214, c.alto * 0.21, c.alto * 0.47, abre=(0, 0))
    c.brazo(c.alto * 0.47 - c.barra / 2, 263, 84)


@talla("HΗ")
def _(c):
    c.asta(0)
    c.asta(372)
    c.brazo(c.medio, 0, 372, 0.8, (0, 0))


@talla("IΙ")
def _(c):
    c.asta(0)


@talla("J")
def _(c):
    c.pluma((0, c.alto), (0, c.alto * 0.6, 0, c.alto * 0.4, 0, c.alto * 0.27), (0, 60, -50, c.abajo - 10, -150, c.abajo - 4), gruesos=(1.12, 0.96, 0.98))


@talla("KΚ")
def _(c):
    c.asta(0)
    c.recta(24, c.alto * 0.44, 280, c.alto, 0.94, (0, 1))
    c.recta(24, c.alto * 0.58, 306, 0, 1, (0, 1))


@talla("L")
def _(c):
    c.asta(0, abre=(2, 1))
    c.brazo(c.abajo, 0, 264)


@talla("MΜ")
def _(c):
    c.recta(0, 0, 42, c.alto, 0.94, (1, 0))
    c.recta(560, 0, 518, c.alto, 0.94, (1, 0))
    c.recta(50, c.alto, 280, c.alto * 0.17, 0.94, (0, 0))
    c.recta(510, c.alto, 280, c.alto * 0.17, 0.94, (0, 0))


@talla("NΝ")
def _(c):
    c.asta(0, grueso=0.92, abre=(1, 0))
    c.asta(392, grueso=0.92, abre=(0, 1))
    c.recta(10, c.alto, 382, 0, 1, (0, 0))


@talla("OΟ")
def _(c):
    c.aro(0, c.alto / 2, 268, c.alto / 2 + 10 - c.barra / 2)


@talla("PΡ")
def _(c):
    c.asta(0, abre=(1, 2))
    a, b = c.arriba, c.alto * 0.42
    c.pluma((0, a), (60, a, 90, a, 120, a), (218, a, 272, a - 46, 272, (a + b) / 2), (272, b + 46, 218, b, 120, b), (90, b, 60, b, 0, b), gruesos=(0.84, 0.84, 1.03, 0.82, 0.82), abre=(0, 0))


@talla("Q")
def _(c):
    c.aro(0, c.alto / 2, 268, c.alto / 2 + 10 - c.barra / 2)
    c.pluma((36, c.alto * 0.26), (110, c.alto * 0.1, 190, -40, 330, -66), gruesos=(0.8, 1.1), abre=(1, 1))


@talla("R")
def _(c):
    c.asta(0, abre=(1, 2))
    a, b = c.arriba, c.alto * 0.45
    c.pluma((0, a), (60, a, 90, a, 118, a), (212, a, 262, a - 44, 262, (a + b) / 2), (262, b + 44, 212, b, 118, b), (90, b, 60, b, 0, b), gruesos=(0.84, 0.84, 1.03, 0.82, 0.82), abre=(0, 0))
    c.recta(122, c.alto * 0.45, 312, 0, 1, (0, 1))


@talla("S")
def _(c):
    h, a, b = c.alto, c.arriba + 9, c.abajo - 9
    c.pluma((228, h * 0.86), (200, h * 0.92, 160, a, 116, a), (40, a, -8, h * 0.86, -8, h * 0.745), (-8, h * 0.6, 60, h * 0.56, 118, h * 0.515), (190, h * 0.46, 250, h * 0.4, 250, h * 0.265),
            (250, h * 0.12, 190, b, 106, b), (50, b, 10, h * 0.085, -26, h * 0.155), gruesos=(1.06, 0.84, 0.98, 1.06, 1.0, 0.84, 1.08))


@talla("TΤ")
def _(c):
    c.asta(0, 0, c.arriba, abre=(1, 0))
    c.brazo(c.arriba, -190, 190, abre=(1, 1))


@talla("U")
def _(c):
    h, b = c.alto, c.abajo - 10
    c.pluma((0, h), (0, h * 0.75, 0, h * 0.55, 0, h * 0.37), (0, h * 0.13, 70, b, 180, b), (290, b, 360, h * 0.13, 360, h * 0.37), (360, h * 0.55, 360, h * 0.75, 360, h), gruesos=(1.12, 0.97, 0.88, 0.97, 1.12))


@talla("V")
def _(c):
    c.recta(0, c.alto, 205, 0, abre=(1, 0))
    c.recta(416, c.alto, 211, 0, abre=(1, 0))


@talla("W")
def _(c):
    for x0, y0, x1, y1, a in ((0, c.alto, 157, 0, 1), (292, c.alto * 0.86, 163, 0, 0), (300, c.alto * 0.86, 429, 0, 0), (592, c.alto, 435, 0, 1)):
        c.recta(x0, y0, x1, y1, 0.92, (a, 0))


@talla("XΧ")
def _(c):
    c.recta(16, c.alto, 366, 0)
    c.recta(350, c.alto, 0, 0, 0.94)


@talla("YΥ")
def _(c):
    c.asta(192, 0, c.alto * 0.4, abre=(1, 0))
    c.recta(0, c.alto, 194, c.alto * 0.36, 0.96, (1, 0))
    c.recta(384, c.alto, 190, c.alto * 0.36, 0.96, (1, 0))


@talla("ZΖ")
def _(c):
    c.brazo(c.arriba, 0, 318, abre=(1, 0))
    c.recta(302, c.alto, 18, 0, 1, (0, 0))
    c.brazo(c.abajo, 0, 330, abre=(0, 1))


@talla("Γ")
def _(c):
    c.asta(0, abre=(1, 2))
    c.brazo(c.arriba, 0, 268)


@talla("Δ")
def _(c):
    c.recta(18, 0, 216, c.alto, abre=(0, 0))
    c.recta(422, 0, 224, c.alto, abre=(0, 0))
    c.brazo(c.abajo, 0, 440, abre=(0, 0))


@talla("Θ")
def _(c):
    c.aro(0, c.alto / 2, 268, c.alto / 2 + 10 - c.barra / 2)
    c.brazo(c.alto / 2, -128, 128, 0.8, (1, 1))


@talla("Λ")
def _(c):
    c.recta(0, 0, 205, c.alto, abre=(1, 0))
    c.recta(416, 0, 211, c.alto, abre=(1, 0))


@talla("Ξ")
def _(c):
    c.brazo(c.arriba, -170, 170, abre=(1, 1))
    c.brazo(c.medio, -120, 120, 0.8, (1, 1))
    c.brazo(c.abajo, -176, 176, abre=(1, 1))


@talla("Π")
def _(c):
    c.asta(0, 0, c.arriba, abre=(1, 0))
    c.asta(372, 0, c.arriba, abre=(1, 0))
    c.brazo(c.arriba, -70, 442, abre=(1, 1))


@talla("Σ")
def _(c):
    c.brazo(c.arriba, 20, 318, abre=(0, 1))
    c.recta(24, c.alto, 176, c.alto * 0.52, 0.96, (0, 0))
    c.recta(176, c.alto * 0.52, 18, 0, 0.96, (0, 0))
    c.brazo(c.abajo, 10, 330, abre=(0, 1))


@talla("Φ")
def _(c):
    c.asta(0)
    c.aro(0, c.alto / 2, 224, c.alto * 0.33, 0.96)


@talla("Ψ")
def _(c):
    c.asta(0)
    h = c.alto
    c.pluma((-206, h), (-206, h * 0.45, -120, h * 0.33, 0, h * 0.33), (120, h * 0.33, 206, h * 0.45, 206, h), gruesos=(1.12, 0.84, 1.12))


@talla("Ω")
def _(c):
    c.arco(0, c.alto * 0.53, 256, c.alto * 0.47 + 10 - c.barra / 2, -66, 246, (0, 0))
    c.brazo(c.abajo, 66, 276, abre=(1, 1))
    c.brazo(c.abajo, -276, -66, abre=(1, 1))


@talla("0")
def _(c):
    c.aro(0, c.alto / 2, 178, c.alto / 2 + 9 - c.barra / 2)


@talla("1")
def _(c):
    c.asta(0, abre=(1, 0))
    c.recta(-142, c.alto * 0.72, 40, c.alto * 0.918, 0.84, (1, 0), "v")


@talla("2")
def _(c):
    h, a = c.alto, c.arriba + 9
    c.pluma((-146, h * 0.775), (-128, h * 0.89, -70, a, 8, a), (100, a, 158, h * 0.86, 158, h * 0.73), (158, h * 0.52, -30, h * 0.34, -134, c.abajo), gruesos=(1.12, 0.84, 1.02, 0.92), abre=(1, 0))
    c.brazo(c.abajo, -171, 178, abre=(0, 1))


@talla("3")
def _(c):
    h, a, b, m = c.alto, c.arriba + 9, c.abajo - 9, c.alto * 0.535
    c.pluma((-140, h * 0.84), (-104, h * 0.92, -60, a, 0, a), (90, a, 142, h * 0.89, 142, h * 0.765), (142, h * 0.61, 70, m, -44, m), gruesos=(1.08, 0.84, 1, 0.8), abre=(1, 1))
    c.pluma((-20, m), (100, m, 164, h * 0.43, 164, h * 0.28), (164, h * 0.12, 96, b, -8, b), (-76, b, -128, h * 0.09, -162, h * 0.18), gruesos=(0.8, 1.03, 0.84, 1.1), abre=(0, 1))


@talla("4")
def _(c):
    c.asta(84, abre=(1, 0))
    c.recta(84, c.alto, -152, c.alto * 0.25 - c.barra / 2 + 5, 0.92, (0, 0))
    c.brazo(c.alto * 0.25, -204, 190, abre=(0, 1))


@talla("5")
def _(c):
    h, b = c.alto, c.abajo - 9
    c.brazo(c.arriba, -112, 144, abre=(0, 1))
    c.recta(-112, h, -124, h * 0.46, 0.96, (0, 0))
    c.pluma((-126, h * 0.5), (-90, h * 0.6, -40, h * 0.62, 8, h * 0.62), (108, h * 0.62, 164, h * 0.51, 164, h * 0.325), (164, h * 0.13, 92, b, -8, b), (-72, b, -122, h * 0.085, -160, h * 0.17), gruesos=(0.8, 0.84, 1.03, 0.84, 1.1), abre=(0, 1))


@talla("6")
def _(c):
    h, r = c.alto, c.alto * 0.312
    c.aro(0, r - 9, 166, r - c.barra / 2)
    c.pluma((124, h * 0.985), (-40, h * 0.88, -166, h * 0.66, -166, r - 9), gruesos=(1.08, 1.03), abre=(1, 0))


@talla("7")
def _(c):
    c.brazo(c.arriba, -172, 170, abre=(1, 0))
    c.recta(162, c.alto, -52, 0, 1, (0, 1))


@talla("8")
def _(c):
    h = c.alto
    c.aro(0, h * 0.745, 134, h * 0.255 + 9 - c.barra / 2, 0.96)
    c.aro(0, h * 0.275, 164, h * 0.275 + 9 - c.barra / 2)


@talla("9")
def _(c):
    h, r = c.alto, c.alto * 0.312
    c.aro(0, h - r + 9, 166, r - c.barra / 2)
    c.pluma((-124, h * 0.015), (40, h * 0.12, 166, h * 0.34, 166, h - r + 9), gruesos=(1.08, 1.03), abre=(1, 0))


@talla(".")
def _(c):
    c.rombo(0, 66)


@talla("·")
def _(c):
    c.rombo(0, c.alto * 0.42)


@talla(":")
def _(c):
    c.rombo(0, 66)
    c.rombo(0, 392)


@talla("…")
def _(c):
    for x in (0, 200, 400):
        c.rombo(x, 66)


@talla(",")
def _(c):
    c.recta(26, 122, -40, -118, 0.94, (1, 0))


@talla(";")
def _(c):
    c.recta(26, 122, -40, -118, 0.94, (1, 0))
    c.rombo(8, 392)


@talla("!")
def _(c):
    c.pluma((0, c.alto), (0, 550, 0, 400, 0, 232), gruesos=(1.24, 0.72))
    c.rombo(0, 66)


@talla("?")
def _(c):
    h, a = c.alto, c.arriba + 9
    c.pluma((-150, h * 0.79), (-126, h * 0.9, -70, a, 6, a), (98, a, 156, h * 0.87, 156, h * 0.74), (156, h * 0.56, 4, h * 0.55, 0, h * 0.325), gruesos=(1.12, 0.84, 1.02, 0.9))
    c.rombo(0, 66)


@talla("'")
def _(c):
    c.pluma((0, c.alto), (0, 640, 0, 560, 0, 470), gruesos=(1.12, 0.66))


@talla('"')
def _(c):
    for x in (0, 150):
        c.pluma((x, c.alto), (x, 640, x, 560, x, 470), gruesos=(1.12, 0.66))


@talla("‘")
def _(c):
    c.recta(-30, 480, 30, 712, 0.86, (1, 0))


@talla("’")
def _(c):
    c.recta(30, 712, -30, 480, 0.86, (1, 0))


@talla("“")
def _(c):
    for x in (0, 156):
        c.recta(x - 30, 480, x + 30, 712, 0.86, (1, 0))


@talla("”")
def _(c):
    for x in (0, 156):
        c.recta(x + 30, 712, x - 30, 480, 0.86, (1, 0))


@talla("«")
def _(c):
    for x in (0, 164):
        c.recta(x + 118, 494, x, 288, 0.74, (1, 0), "h")
        c.recta(x + 118, 82, x, 288, 0.74, (1, 0), "h")


@talla("»")
def _(c):
    for x in (0, 164):
        c.recta(x, 494, x + 118, 288, 0.74, (1, 0), "h")
        c.recta(x, 82, x + 118, 288, 0.74, (1, 0), "h")


@talla("(")
def _(c):
    c.pluma((104, 768), (-36, 560, -36, 120, 104, -88), gruesos=(0.94, 0.94))


@talla(")")
def _(c):
    c.pluma((0, 768), (140, 560, 140, 120, 0, -88), gruesos=(0.94, 0.94))


@talla("[")
def _(c):
    c.asta(0, -88, 768, 0.86, (0, 0))
    c.brazo(768 - 36, 0, 128, 0.74)
    c.brazo(-88 + 36, 0, 128, 0.74)


@talla("]")
def _(c):
    c.asta(0, -88, 768, 0.86, (0, 0))
    c.brazo(768 - 36, 0, -128, 0.74)
    c.brazo(-88 + 36, 0, -128, 0.74)


@talla("/")
def _(c):
    c.recta(0, -70, 268, 770, 0.84)


@talla("\\")
def _(c):
    c.recta(0, 770, 268, -70, 0.84)


@talla("|")
def _(c):
    c.asta(0, -88, 768, 0.8)


@talla("-")
def _(c):
    c.brazo(284, 0, 196, 0.86, (1, 1))


@talla("–")
def _(c):
    c.brazo(284, 0, 400, 0.8, (1, 1))


@talla("—")
def _(c):
    c.brazo(284, 0, 740, 0.8, (1, 1))


@talla("_")
def _(c):
    c.brazo(-70, 0, 400, 0.74, (1, 1))


@talla("+")
def _(c):
    c.brazo(300, 0, 380, 0.84, (1, 1))
    c.asta(190, 110, 490, 0.88)


@talla("=")
def _(c):
    c.brazo(394, 0, 360, 0.8, (1, 1))
    c.brazo(206, 0, 360, 0.8, (1, 1))


@talla("<")
def _(c):
    c.recta(340, 520, 0, 316, 0.8, (1, 0), "v")
    c.recta(340, 80, 0, 284, 0.8, (1, 0), "v")


@talla(">")
def _(c):
    c.recta(0, 520, 340, 316, 0.8, (1, 0), "v")
    c.recta(0, 80, 340, 284, 0.8, (1, 0), "v")


@talla("*")
def _(c):
    for a in (90, 210, 330):
        x, y = cos(radians(a)) * 128, sin(radians(a)) * 128
        c.recta(-x, 560 - y, x, 560 + y, 0.66, (1, 1), "x")


@talla("#")
def _(c):
    for x in (96, 262):
        c.recta(x - 34, 0, x + 34, c.alto, 0.76)
    for y in (0.34, 0.66):
        c.brazo(c.alto * y, 0, 358, 0.7, (1, 1))


@talla("%")
def _(c):
    c.aro(0, c.alto - 158, 112, 168 - c.barra * 0.4, 0.8)
    c.aro(392, 158, 112, 168 - c.barra * 0.4, 0.8)
    c.recta(42, -14, 350, c.alto + 14, 0.8)


@talla("&")
def _(c):
    h, a, b = c.alto, c.arriba + 9, c.abajo - 9
    c.pluma((330, h * 0.44), (300, h * 0.2, 210, b, 104, b), (6, b, -46, h * 0.1, -46, h * 0.235), (-46, h * 0.44, 214, h * 0.5, 214, h * 0.755), (214, h * 0.87, 166, a, 104, a), (36, a, -6, h * 0.87, -6, h * 0.76),
            (-6, h * 0.58, 170, h * 0.36, 346, 26), gruesos=(1.06, 0.84, 1.03, 0.94, 0.84, 0.98, 1.1))


@talla("@")
def _(c):
    c.arco(0, c.alto * 0.44, 330, c.alto * 0.52, 0, 296, (0, 1), 0.72)
    c.aro(-14, c.alto * 0.44, 138, c.alto * 0.235, 0.78)
    c.pluma((146, c.alto * 0.68), (140, c.alto * 0.5, 128, c.alto * 0.22, 212, c.alto * 0.22), (290, c.alto * 0.22, 330, c.alto * 0.32, 330, c.alto * 0.44), gruesos=(0.86, 0.62, 0.74), abre=(1, 0))


@talla("€")
def _(c):
    c.arco(20, c.alto / 2, 236, c.alto / 2 + 10 - c.barra / 2, 52, 308)
    c.brazo(c.alto * 0.59, -290, 70, 0.68, (1, 1))
    c.brazo(c.alto * 0.41, -290, 48, 0.68, (1, 1))


@talla("$")
def _(c):
    TALLAS["S"](c)
    c.asta(112, -96, 796, 0.62)


@talla("°")
def _(c):
    c.aro(0, c.alto - 118, 88, 100, 0.72)


# Los acentos. Se posan en lo alto de la letra: aquí la y cuenta desde ahí.
ACENTOS = {}


def acento(marca, encima=True):
    return lambda hacer: ACENTOS.update({marca: (hacer, encima)}) or hacer


@acento("\u0301")
def _(c):
    c.recta(-52, 58, 62, 196, 0.86, (0, 1))


@acento("\u0300")
def _(c):
    c.recta(52, 58, -62, 196, 0.86, (0, 1))


@acento("\u0302")
def _(c):
    c.recta(-104, 62, 0, 182, 0.74, (1, 0))
    c.recta(104, 62, 0, 182, 0.74, (1, 0))


@acento("\u0308")
def _(c):
    for x in (-98, 98):
        c.rombo(x, 122, 66)


@acento("\u0303")
def _(c):
    c.pluma((-146, 82), (-120, 150, -84, 168, -44, 146), (-10, 128, 10, 116, 44, 98), (84, 76, 120, 94, 146, 162), gruesos=(0.86, 0.82, 0.82, 0.86))


@acento("\u030a")
def _(c):
    c.aro(0, 124, 70, 72, 0.64)


@acento("\u0327", encima=False)
def _(c):
    c.pluma((10, 30), (4, -20, 84, -44, 84, -112), (84, -176, 10, -196, -62, -178), gruesos=(0.7, 0.8, 0.9), abre=(0, 1))


CON_ACENTO = "ÁÀÂÄÃÅÇÉÈÊËÍÌÎÏÑÓÒÔÖÕÚÙÛÜÝ"


# ---- de los trazos a la letra ----------------------------------------------------------------------------------------------------

PASO = 20  # cada cuánto se mide el perfil de una letra, de abajo arriba
GRIEGAS = dict(zip("άέήίόύώϊϋΐΰς", "αεηιουωιυιυσ"))  # en mayúsculas no llevan acento
VUELTAS = {"¿": "?", "¡": "!"}


class Letra:
    """Una letra ya tallada, con sus perfiles: hasta dónde llega por cada lado a cada altura."""

    def __init__(self, contornos, alto):
        self.contornos, self.alto = contornos, alto
        self.izquierda, self.derecha = min(x for c in contornos for x, _, _ in c), max(x for c in contornos for x, _, _ in c)
        filas = {}
        for contorno in contornos:
            for (x0, y0), (x1, y1) in _tramos(contorno):
                for f in range(int(min(y0, y1) // PASO), int(max(y0, y1) // PASO) + 2):
                    if min(y0, y1) <= f * PASO <= max(y0, y1):
                        x = x0 if y0 == y1 else x0 + (x1 - x0) * (f * PASO - y0) / (y1 - y0)
                        a, b = filas.get(f, (x, x))
                        filas[f] = min(a, x), max(b, x)
        self.entra = [[], []]  # cuánto se mete hacia dentro cada lado; se mira también un poco más arriba y más abajo, que en diagonal también se rozan
        for f in range(ALTAS // PASO + 1):
            cerca = [filas[g] for g in (f - 2, f - 1, f, f + 1, f + 2) if g in filas]
            self.entra[0].append(min(HONDO, min(a for a, _ in cerca) - self.izquierda) if cerca else HONDO)
            self.entra[1].append(min(HONDO, self.derecha - max(b for _, b in cerca)) if cerca else HONDO)


def _tramos(contorno):
    """El contorno en segmentos cortos. En TrueType, entre dos puntos de control seguidos hay uno de paso a mitad de camino, pero aquí van todos escritos."""
    puntos = contorno + contorno[:1]
    a = puntos[0]
    i = 1
    while i < len(puntos):
        if puntos[i][2]:
            yield a[:2], puntos[i][:2]
            a = puntos[i]
            i += 1
        else:
            control, b = puntos[i], (puntos + puntos[1:2])[i + 1]
            antes = a[:2]
            for s in (0.25, 0.5, 0.75, 1):
                ahora = tuple((1 - s) ** 2 * p + 2 * s * (1 - s) * q + s * s * r for p, q, r in zip(a[:2], control[:2], b[:2]))
                yield antes, ahora
                antes = ahora
            a = b
            i += 2


@cache
def _hueco(una: tuple, otra: tuple) -> int:
    """El blanco entre dos perfiles para que se vean a la misma distancia que dos letras rectas: lo que está cerca empuja mucho más que lo que está lejos."""
    fondos = [a + b for a, b in zip(una, otra)]
    pide = len(fondos) / ENTRE ** 3
    bajo, alto = -2.0 * HONDO, 2.0 * ENTRE
    while alto - bajo > 0.5:
        medio = (bajo + alto) / 2
        if min(fondos) + medio <= MINIMO or sum((medio + f) ** -3 for f in fondos) > pide:
            bajo = medio
        else:
            alto = medio
    return round(alto)


def _entre(una: Letra, otra: Letra) -> int:
    filas = min(una.alto, otra.alto) // PASO + 1
    return _hueco(tuple(round(d) for d in una.entra[1][:filas]), tuple(round(d) for d in otra.entra[0][:filas]))


def _tallar(hacer, *medidas) -> list:
    c = Cincel(*medidas)
    hacer(c)
    return c.contornos


def _mover(contornos, dx, dy=0.0):
    return [[(x + dx, y + dy, paso) for x, y, paso in c] for c in contornos]


class Fuente:
    def __init__(self):
        altas, bajas = (ALTAS, 1.0, 98), (BAJAS, 0.87, 91)
        letras = {}
        self.mapa = {" ": " ", "\u00a0": " "}  # de cada carácter, su dibujo
        dibujos = {}
        for signo, hacer in TALLAS.items():
            nombre = dibujos.setdefault(hacer, signo)
            self.mapa[signo] = nombre
            if signo.isalpha():
                self.mapa[signo.lower()] = nombre.lower()
            if nombre == signo:
                letras[nombre] = Letra(_tallar(hacer, *altas), ALTAS)
                if signo.isalpha():
                    letras[nombre.lower()] = Letra(_tallar(hacer, *bajas), BAJAS)
        for signo, de in VUELTAS.items():  # al abrir, los mismos signos cabeza abajo
            letras[signo] = Letra([[(-x, ALTAS - y, paso) for x, y, paso in c] for c in letras[de].contornos], ALTAS)
            self.mapa[signo] = signo
        self.mapa |= {signo: self.mapa[de] for signo, de in GRIEGAS.items()}

        recta = letras["H"]
        self.glifos, self.avances = {".notdef": Letra(_caja(), ALTAS).contornos, " ": []}, {".notdef": 460, " ": ESPACIO}
        self.letras = letras
        for nombre, letra in letras.items():
            antes, despues = _entre(recta, letra) - ENTRE / 2, _entre(letra, recta) - ENTRE / 2
            self.glifos[nombre] = _mover(letra.contornos, antes - letra.izquierda)
            self.avances[nombre] = round(antes + letra.derecha - letra.izquierda + despues)
            letra.margenes = antes, despues
        self.acentos = {marca: _tallar(hacer, *altas) for marca, (hacer, _) in ACENTOS.items()}
        self.glifos |= self.acentos
        self.avances |= dict.fromkeys(self.acentos, 0)
        self.compuestos = {}
        for signo in CON_ACENTO:
            for cual in (signo, signo.lower()):
                base, marca = unicodedata.normalize("NFD", cual)
                letra, encima = letras[base], ACENTOS[marca][1]
                centro = letra.margenes[0] + (letra.derecha - letra.izquierda) / 2
                self.compuestos[cual] = base, marca, round(centro), letra.alto if encima else 0
                self.avances[cual], self.mapa[cual] = self.avances[base], cual
        self.orden = [*self.glifos, *self.compuestos]
        self.numero = {nombre: i for i, nombre in enumerate(self.orden)}

    def acercar(self) -> dict[tuple[int, int], int]:
        """Lo que hay que mover a la segunda de cada pareja. Solo de las del español: con las demás el fichero sería el doble. Y los puntos no se
        arriman a las cifras: una IP se tiene que leer sin pensar."""
        altas = list("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        bajas = [n.lower() for n in altas]
        cifras, signos = list("0123456789"), list("¿¡?!.,:;…«»“”‘’\"'()-–/")
        tildes = {}
        for nombre in "ÁÉÍÓÚÜÑáéíóúüñ":
            tildes.setdefault(self.compuestos[nombre][0], []).append(nombre)
        parejas = {}
        for unas, otras in ((altas, altas + bajas), (bajas, bajas), (altas + bajas, signos), (signos, altas + bajas + signos), (cifras, cifras)):
            for una in unas:
                for otra in otras:
                    cuanto = _entre(self.letras[una], self.letras[otra]) - round(self.letras[una].margenes[1] + self.letras[otra].margenes[0])
                    if abs(cuanto) >= 9:
                        for a in (una, *tildes.get(una, ())):
                            for b in (otra, *tildes.get(otra, ())):
                                parejas[self.numero[a], self.numero[b]] = cuanto
        return parejas


def _caja():
    c = Cincel()
    c.asta(0, abre=(0, 0))
    c.asta(300, abre=(0, 0))
    c.brazo(c.arriba, 0, 300, abre=(0, 0))
    c.brazo(c.abajo, 0, 300, abre=(0, 0))
    return c.contornos


# ---- el fichero ------------------------------------------------------------------------------------------------------------------

def _entero(contornos):
    return [[(round(x), round(y), paso) for x, y, paso in c] for c in contornos]


def _simple(contornos) -> bytes:
    contornos = _entero(contornos)
    if not contornos:
        return b""
    puntos = [p for c in contornos for p in c]
    xs, ys = [p[0] for p in puntos], [p[1] for p in puntos]
    finales, n = [], -1
    for c in contornos:
        n += len(c)
        finales.append(n)
    marcas, px, py, x, y = [], b"", b"", 0, 0
    for i, (nx, ny, paso) in enumerate(puntos):
        marca = paso | (0x40 if i == 0 else 0)  # 0x40: los contornos se pisan
        for d, corto, mismo in ((nx - x, 0x02, 0x10), (ny - y, 0x04, 0x20)):
            dato = b""
            if d == 0:
                marca |= mismo
            elif -256 < d < 256:
                marca |= corto | (mismo if d > 0 else 0)
                dato = bytes([abs(d)])
            else:
                dato = struct.pack(">h", d)
            if corto == 0x02:
                px += dato
            else:
                py += dato
        marcas.append(marca)
        x, y = nx, ny
    seguidas = bytearray()
    i = 0
    while i < len(marcas):
        veces = 1
        while i + veces < len(marcas) and marcas[i + veces] == marcas[i] and veces < 256:
            veces += 1
        seguidas += bytes([marcas[i] | 0x08, veces - 1]) if veces > 2 else bytes([marcas[i]]) * veces
        i += veces
    return struct.pack(f">hhhhh{len(finales)}HH", len(contornos), min(xs), min(ys), max(xs), max(ys), *finales, 0) + bytes(seguidas) + px + py


def _limites(contornos):
    xs, ys = zip(*[(x, y) for c in _entero(contornos) for x, y, _ in c]) if contornos else ((0,), (0,))
    return min(xs), min(ys), max(xs), max(ys)


def tablas(fuente: Fuente | None = None) -> dict[str, bytes]:
    f = fuente or Fuente()
    dibujos, limites = [], []
    for nombre in f.orden:
        if nombre in f.compuestos:
            base, marca, dx, dy = f.compuestos[nombre]
            a, b = _limites(f.glifos[base]), _limites(_mover(f.glifos[marca], dx, dy))
            caja = min(a[0], b[0]), min(a[1], b[1]), max(a[2], b[2]), max(a[3], b[3])
            dibujos.append(struct.pack(">hhhhhHHhhHHhh", -1, *caja, 0x0001 | 0x0002 | 0x0020 | 0x0200 | 0x0400, f.numero[base], 0, 0, 0x0001 | 0x0002, f.numero[marca], dx, dy))
        else:
            caja = _limites(f.glifos[nombre])
            dibujos.append(_simple(f.glifos[nombre]))
        limites.append(caja)
    glyf, sitios = b"", [0]
    for d in dibujos:
        glyf += d + b"\0" * (-len(d) % 4)
        sitios.append(len(glyf))
    avances = [f.avances[n] for n in f.orden]
    hondos = [min(l[i] for l in limites) for i in (0, 1)] + [max(l[i] for l in limites) for i in (2, 3)]
    medidas = {n: (sum(map(len, f.glifos[n])), len(f.glifos[n])) for n in f.glifos}
    juntas = [(medidas[b][0] + medidas[m][0], medidas[b][1] + medidas[m][1]) for b, m, *_ in f.compuestos.values()]
    fecha = 3_849_120_000  # siempre la misma, para que el fichero no cambie si no cambia el dibujo

    codigos = sorted((ord(c), f.numero[n]) for c, n in f.mapa.items())
    grupos = []
    for codigo, numero in codigos:
        if grupos and grupos[-1][1] == codigo - 1 and numero - codigo == grupos[-1][2]:
            grupos[-1][1] = codigo
        else:
            grupos.append([codigo, codigo, numero - codigo])
    grupos.append([0xFFFF, 0xFFFF, 1])
    n, salto = len(grupos), int(log2(len(grupos)))
    cmap = struct.pack(f">HHHHHHH{n}HH{n}H{n}H{n}H", 4, 16 + 8 * n, 0, 2 * n, 2 ** (salto + 1), salto, 2 * n - 2 ** (salto + 1),
                       *(g[1] for g in grupos), 0, *(g[0] for g in grupos), *(g[2] % 65536 for g in grupos), *[0] * n)
    cmap = struct.pack(">HHHHIHHI", 0, 2, 0, 3, 20, 3, 1, 20) + cmap

    parejas = sorted(f.acercar().items())
    n, salto = len(parejas), int(log2(len(parejas)))
    kern = struct.pack(">HHHHHHHHH", 0, 1, 0, 14 + 6 * n, 1, n, 6 * 2 ** salto, salto, 6 * (n - 2 ** salto)) + b"".join(struct.pack(">HHh", a, b, k) for (a, b), k in parejas)

    textos = {1: "Lapidaria", 2: "Bold", 3: "Eye of God: Lapidaria Bold 1.0", 4: "Lapidaria Bold", 5: "Version 1.0", 6: "Lapidaria-Bold"}
    letreros, fichas = b"", b""
    for cual, texto in textos.items():
        dato = texto.encode("utf-16-be")
        fichas += struct.pack(">HHHHHH", 3, 1, 0x409, cual, len(dato), len(letreros))
        letreros += dato

    return {
        "OS/2": struct.pack(">HhHHH10hh10sIIII4sHHHhhhHHIIhhHHH", 4, round(sum(avances) / len(avances)), 700, 5, 0, 650, 600, 0, 75, 650, 600, 0, 350, 50, 260, 0, bytes([2, 11, 8, 3, 2, 2, 2, 2, 2, 4]),
                            0b111 | 1 << 7, 0, 0, 0, b"OJO ", 0x20 | 0x80, codigos[0][0], codigos[-1][0], SUBE, -BAJA, 0, SUBE, BAJA, 1, 0, BAJAS, ALTAS, 0, 32, 2),
        "cmap": cmap,
        "glyf": glyf,
        "head": struct.pack(">IIIIHHQQhhhhHHhhh", 0x10000, 0x10000, 0, 0x5F0F3CF5, 0b1011, CUERPO, fecha, fecha, *hondos, 1, 8, 2, 1, 0),
        "hhea": struct.pack(">IhhhHhhhhhh4hhH", 0x10000, SUBE, -BAJA, 0, max(avances), hondos[0], min(a - l[2] for a, l in zip(avances, limites)), hondos[2], 1, 0, 0, 0, 0, 0, 0, 0, len(avances)),
        "hmtx": b"".join(struct.pack(">Hh", a, l[0]) for a, l in zip(avances, limites)),
        "kern": kern,
        "loca": struct.pack(f">{len(sitios)}I", *sitios),
        "maxp": struct.pack(">IHHHHHHHHHHHHHH", 0x10000, len(f.orden), *map(max, zip(*medidas.values())), *map(max, zip(*juntas)), 1, 0, 0, 0, 0, 0, 0, 2, 1),
        "name": struct.pack(">HHH", 0, len(textos), 6 + len(fichas)) + fichas + letreros,
        "post": struct.pack(">IIhhIIIII", 0x30000, 0, -120, 70, 0, 0, 0, 0, 0),
    }


def _suma(datos: bytes) -> int:
    datos += b"\0" * (-len(datos) % 4)
    return sum(struct.unpack(f">{len(datos) // 4}I", datos)) % 2 ** 32


def fichero(tablas: dict[str, bytes], woff: bool = True) -> bytes:
    """Las tablas en un fichero, WOFF o TrueType."""
    n, salto = len(tablas), int(log2(len(tablas)))
    inicio = struct.pack(">IHHHH", 0x10000, n, 16 * 2 ** salto, salto, 16 * (n - 2 ** salto))
    def montar(con):
        indice, cuerpo = b"", b""
        for nombre, datos in sorted(con.items()):
            indice += struct.pack(">4sIII", nombre.encode(), _suma(tablas[nombre]), 12 + 16 * n + len(cuerpo), len(datos))  # la suma, sin el ajuste
            cuerpo += datos + b"\0" * (-len(datos) % 4)
        return inicio + indice + cuerpo
    ajuste = (0xB1B0AFBA - _suma(montar(tablas))) % 2 ** 32
    completas = tablas | {"head": tablas["head"][:8] + struct.pack(">I", ajuste) + tablas["head"][12:]}
    entero = montar(completas)
    if not woff:
        return entero
    indice, cuerpo = b"", b""
    for nombre, datos in sorted(completas.items()):
        junto = min(zlib.compress(datos, 9), datos, key=len)
        indice += struct.pack(">4sIIII", nombre.encode(), 44 + 20 * n + len(cuerpo), len(junto), len(datos), _suma(tablas[nombre]))
        cuerpo += junto + b"\0" * (-len(junto) % 4)
    return struct.pack(">4sIIHHIHHIIIII", b"wOFF", 0x10000, 44 + len(indice) + len(cuerpo), n, 0, len(entero), 1, 0, 0, 0, 0, 0, 0) + indice + cuerpo


if __name__ == "__main__":
    hecho = fichero(tablas(), woff="--ttf" not in sys.argv)
    destino = Path(sys.argv[sys.argv.index("--ttf") + 1]) if "--ttf" in sys.argv else DESTINO
    destino.write_bytes(hecho)
    print(f"{destino}: {len(hecho) / 1024:.1f} KB")
