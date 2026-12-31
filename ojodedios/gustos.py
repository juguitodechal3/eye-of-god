"""Lo que se elige en «Personalizar»: qué dios mira y cómo se ve, se oye y saluda.

Vive en gustos.json, junto a los resultados de la ventana, y vale para todo: la ventana, los informes y la terminal. Si falta o está
roto, el programa va como venía.
"""

from __future__ import annotations

import json
import random
import re
import threading
from dataclasses import asdict, dataclass, fields, replace
from pathlib import Path

from .modelo import escribir_privado, limpiar
from .panteon import DIOSES, Dios

FICHERO = Path(__file__).resolve().parent.parent / "gustos.json"
AZAR, SUYOS = "azar", "suyos"
_SUERTE = random.choice(list(DIOSES))  # el que toca al azar es el mismo mientras el programa esté abierto
_cerrojo = threading.Lock()


@dataclass(frozen=True)
class Gustos:
    dios: str = "zeus"  # o AZAR: uno cualquiera cada vez que se abre
    colores: str = SUYOS  # los del dios que mira, o los de otro
    letras: str = "codigo"
    aspecto: str = "ascii"  # ascii (letras) o render (escultura iluminada)
    kratos: str = "joven"  # joven (era griega, afeitado) o nordico (barba completa)
    cinematica: str = "tormenta"  # tormenta, eclipse, forja o grieta
    tormenta: str = "normal"
    halo: str = ""  # la palabra que gira alrededor; vacía, el nombre del programa
    lema: str = ""  # la frase de la entrada; vacía, la de cada dios
    intro: bool = True
    silencio: bool = False
    musica: bool = True
    truenos: bool = True
    avisos: bool = False  # un trueno con cada hallazgo
    volumen: int = 70
    voz: str = "reglas"  # quién piensa por el dios; de serie, ninguna IA
    modelo: str = ""  # el de esa IA; vacío, el suyo de siempre

    @property
    def mira(self) -> str:
        return _SUERTE if self.dios == AZAR else self.dios

    @property
    def paleta(self) -> Dios:
        return DIOSES[self.mira if self.colores == SUYOS else self.colores]


VALEN = {"dios": (*DIOSES, AZAR), "colores": (SUYOS, *DIOSES), "letras": ("codigo", "griego", "binario"), "aspecto": ("ascii", "render"),
         "kratos": ("joven", "nordico"), "cinematica": ("tormenta", "eclipse", "forja", "grieta"),
         "tormenta": ("calma", "normal", "desatada"), "volumen": range(101), "voz": ("nada", "reglas", "claude", "api", "gemini", "grok", "openai", "ollama", "compat")}
ES_MODELO = re.compile(r"[A-Za-z0-9][\w./:-]*")  # acaba en una orden: que no pueda pasar por una opción
CABEN = {"halo": 40, "lema": 90, "modelo": 80}  # letras
_CLASES = {campo.name: type(campo.default) for campo in fields(Gustos)}


def _comprobar(campo: str, valor):
    if campo not in _CLASES:
        raise ValueError(f"Aquí no se puede personalizar «{limpiar(campo, 40)}».")
    if type(valor) is not _CLASES[campo] or valor not in VALEN.get(campo, (valor,)):
        raise ValueError(f"«{limpiar(str(valor), 40)}» no vale para «{campo}».")
    if campo in CABEN:
        valor = limpiar(valor, CABEN[campo] + 1)
        if len(valor) > CABEN[campo]:
            raise ValueError(f"Es demasiado largo: caben {CABEN[campo]} letras.")
    if campo == "modelo" and valor and not ES_MODELO.fullmatch(valor):
        raise ValueError("Ese no es el nombre de un modelo.")
    return valor


def cargar() -> Gustos:
    """Lo guardado. De un fichero tocado a mano se queda con lo que esté bien."""
    try:
        guardado = json.loads(FICHERO.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return Gustos()
    buenos = {}
    for campo in _CLASES:
        try:
            buenos[campo] = _comprobar(campo, guardado[campo])
        except (LookupError, TypeError, ValueError):
            pass
    return Gustos(**buenos)


def cambiar(cambios: dict) -> Gustos:
    """Guarda lo que se ha tocado y devuelve cómo queda todo. ValueError si algo no vale: entonces no se guarda nada."""
    buenos = {campo: _comprobar(campo, valor) for campo, valor in cambios.items()}
    if "voz" in buenos:
        buenos.setdefault("modelo", "")  # el de una IA no vale para otra
    with _cerrojo:
        nuevos = replace(cargar(), **buenos)
        escribir_privado(FICHERO, json.dumps(asdict(nuevos), ensure_ascii=False, indent=1) + "\n")
    return nuevos
