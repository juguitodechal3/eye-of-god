"""Lo que se ve en la terminal."""

from __future__ import annotations

import os
import shutil
import sys
import threading
import time
from functools import cache
from itertools import groupby, product, zip_longest
from math import dist

from . import arte, gustos
from .modelo import Hallazgo, limpiar
from .panteon import Dios

ETIQUETAS = {"critica": "CRÍTICA", "alta": "ALTA", "media": "MEDIA", "baja": "BAJA", "info": "INFO"}
_COLORES = {"critica": "1;97;41", "alta": "1;31", "media": "1;33", "baja": "36", "info": "2",
            "tenue": "2", "fuerte": "1", "bien": "32", "mal": "31"}
DATO, AIRE = 12, 3  # ancho del nombre de cada dato y separación con el dibujo


def _tintas(paleta: Dios) -> dict[str, str]:
    """Los colores de un retrato (arte.py dice cuál es cada uno): los suyos o, si la terminal no llega a tanto, los más parecidos."""
    exactos = os.environ.get("COLORTERM") in ("truecolor", "24bit")
    tintas = dict(zip("123456", (f"38;5;{gris}" for gris in (237, 240, 244, 248, 252, 231))))
    for letras, color, blanco, luces in (("78", paleta.oro, 0, (1, 0.6)), ("ab", paleta.iris, 0, (1, 0.5)), ("9f", paleta.fantasma, 0, (1, 0.6)), ("edc", paleta.tormenta, 0.4, (1, 0.65, 0.38))):
        for tinta, luz in zip(letras, luces):
            rgb = tuple(round((int(color[i:i + 2], 16) * (1 - blanco) + 255 * blanco) * luz) for i in (1, 3, 5))
            tintas[tinta] = "38;2;{};{};{}".format(*rgb) if exactos else f"38;5;{_parecido(rgb)}"
    return tintas


def _parecido(rgb: tuple[int, int, int]) -> int:
    """El más parecido, a ojo, de los 240 colores fijos de cualquier terminal."""
    fijos = {16 + 36 * r + 6 * g + b: tuple(n and 55 + 40 * n for n in (r, g, b)) for r, g, b in product(range(6), repeat=3)} | {232 + n: (8 + 10 * n,) * 3 for n in range(24)}
    return min(fijos, key=lambda n: dist(_visto(rgb), _visto(fijos[n])))


@cache
def _visto(rgb: tuple[int, int, int]) -> tuple[float, float, float]:
    """Luz y tono en un espacio donde estar cerca es parecerse (OKLab). El tono pesa más: cambiado, se nota más."""
    r, g, b = (c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in (canal / 255 for canal in rgb))
    l, m, s = (v ** (1 / 3) for v in (0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b, 0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b, 0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b))
    return 0.2104542553 * l + 0.7936177850 * m - 0.0040720468 * s, 1.7 * (1.9779984951 * l - 2.4285922050 * m + 0.4505937099 * s), 1.7 * (0.0259040371 * l + 0.7827717662 * m - 0.8086757660 * s)


class Consola:
    def __init__(self, salida=None, color: bool | None = None, silenciosa: bool = False):
        self.salida = salida or sys.stdout
        self.silenciosa = silenciosa
        self.interactiva = not silenciosa and self.salida.isatty()
        self.color = color if color is not None else self.interactiva and "NO_COLOR" not in os.environ
        self._cerrojo = threading.Lock()
        self._ultimo_avance = 0.0
        self._hay_avance = False

    def pintar(self, texto: str, estilo: str) -> str:
        return f"\x1b[{_COLORES.get(estilo, estilo)}m{texto}\x1b[0m" if self.color else texto

    def linea(self, texto: str = "") -> None:
        if self.silenciosa:
            return
        with self._cerrojo:
            self._escribir(("\r\x1b[K" if self._hay_avance else "") + texto + "\n")
            self._hay_avance = False

    def _escribir(self, texto: str) -> None:
        try:
            self.salida.write(texto)
            self.salida.flush()
        except OSError:  # la terminal se cerró: los resultados siguen yendo al disco
            self.silenciosa, self.interactiva = True, False

    def avance(self, titulo: str, hechos: int = 0, total: int = 0, detalle: str = "") -> None:
        """Línea de progreso que se reescribe; solo tiene sentido en una terminal."""
        if not self.interactiva or time.monotonic() - self._ultimo_avance < 0.1:
            return
        texto = ", ".join(x for x in (f"{titulo} {hechos}/{total}" if total else titulo, detalle) if x)
        with self._cerrojo:
            self._ultimo_avance = time.monotonic()
            ancho = shutil.get_terminal_size().columns - 1
            self._escribir("\r\x1b[K" + self.pintar("  " + limpiar(texto, max(ancho - 2, 10)), "tenue"))
            self._hay_avance = True

    def peticion(self, metodo: str, url: str, resultado: object) -> None:
        """Una petición al objetivo. En la terminal serían demasiadas líneas: están en peticiones.log."""

    def portada(self, version: str, datos: list[tuple[str, str]]) -> None:
        """El dios que mira y, a su lado si caben, los datos del escaneo. Fuera de una terminal, solo los datos."""
        elegido = gustos.cargar()
        retrato, tintas = arte.retrato(elegido.mira), _tintas(elegido.paleta)
        ancho = shutil.get_terminal_size().columns if self.interactiva else 0
        al_lado = ancho >= arte.ANCHO + AIRE + 48
        libre = max(8, ancho - (arte.ANCHO + AIRE if al_lado else 0) - DATO - 2) if ancho else 10_000
        texto = [f" {self.pintar(f'Eye of God {version}', 'fuerte')}", ""]
        for nombre, valor in datos:
            valor = limpiar(valor, 2000)
            for i in range(0, max(1, len(valor)), libre):
                texto.append(f" {self.pintar(f'{"" if i else nombre:<{DATO}}', 'tenue')} {valor[i:i + libre]}")
        dibujo = [self._tenir(*fila, tintas) for fila in zip(*retrato)] if ancho >= arte.ANCHO else []
        if ancho > len(arte.NOMBRE[0]):
            texto = [*(f" {self.pintar(f, tintas[tinta])}" for f, tinta in zip(arte.NOMBRE, "696")), "", *texto]
        self.linea()
        if al_lado:
            texto = [""] * max(0, (len(dibujo) - len(texto)) // 2) + texto
            for izquierda, derecha in zip_longest(dibujo, texto, fillvalue=""):
                self.linea((izquierda or " " * arte.ANCHO) + " " * AIRE + derecha)
        else:
            for linea in [*dibujo, *([""] if dibujo else []), *texto]:
                self.linea(linea)
        self.linea()

    def _tenir(self, letras: str, colores: str, tintas: dict[str, str]) -> str:
        trozos, i = [], 0
        for tinta, grupo in groupby(colores):
            trozo = letras[i:i + len(list(grupo))]
            trozos.append(trozo if tinta == "0" else self.pintar(trozo, tintas[tinta]))
            i += len(trozo)
        return "".join(trozos)

    def fase(self, numero: int, total: int, titulo: str) -> None:
        self.linea(self.pintar(f"[{numero}/{total}] {titulo}", "fuerte"))

    def fin_fase(self, resumen: str, segundos: float, estado: str = "hecha") -> None:
        marca = self.pintar(*{"hecha": ("✔", "bien"), "omitida": ("–", "tenue")}.get(estado, ("✘", "mal")))
        self.linea(f"  {marca} {limpiar(resumen)}  {self.pintar(f'{segundos:.0f} s', 'tenue')}")

    def aviso(self, texto: str) -> None:
        self.linea(f"  {self.pintar('!', 'media')} {limpiar(texto)}")

    def hallazgo(self, h: Hallazgo) -> None:
        if h.severidad == "info":
            return  # son muchos y no corren prisa: están en el informe
        etiqueta = self.pintar(f" {ETIQUETAS[h.severidad]:<8}", h.severidad)
        self.linea(f"  {etiqueta} {limpiar(h.titulo, 90)}  {self.pintar(limpiar(h.url or h.activo, 140), 'tenue')}")
