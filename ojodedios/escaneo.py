"""Un escaneo de principio a fin. Es el mismo lo pida la terminal o la ventana."""

from __future__ import annotations

import fcntl
import math
import re
import unicodedata
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from . import informe
from .alcance import Alcance
from .consola import Consola
from .fases import FASES
from .modelo import Estado, escribir_privado
from .motor import Contexto, Fase, Opciones, ejecutar_fases, elegir
from .ritmo import Cancelado
from .sesion import Cuenta

RITMO = 10.0


class ErrorUso(Exception):
    """Lo que se pide no se puede hacer así. El mensaje dice cómo arreglarlo."""


class SinPermiso(ErrorUso):
    """El alcance no dice de dónde sale el permiso, y lo pedido envía tráfico al objetivo."""


def leer_ritmo(texto: str) -> float:
    """Peticiones por segundo, con coma o con punto."""
    try:
        valor = float(texto.replace(",", "."))
    except ValueError:
        valor = 0.0
    if not 0 < valor < math.inf:
        raise ValueError("tiene que ser un número de peticiones por segundo mayor que cero")
    return valor


def comprobar(alcance: Alcance, opciones: Opciones) -> list[Fase]:
    """Las fases que tocan, si se puede empezar."""
    fases = elegir(FASES, opciones)
    if not fases:
        raise ErrorUso("con esas opciones no queda ninguna fase que hacer")
    if not alcance.autorizacion and any(f.activa for f in fases):
        raise SinPermiso("falta decir de dónde sale el permiso")
    return fases


def crear(alcance: Alcance, opciones: Opciones, programa: str, raiz: Path) -> tuple[Estado, Path]:
    """Un escaneo nuevo, con su carpeta y una copia del alcance con que se hizo."""
    carpeta = _carpeta_nueva(raiz / apodo(programa))
    escribir_privado(carpeta / "alcance.txt", alcance.texto)
    return Estado(programa, opciones=asdict(opciones)), carpeta


def cargar(carpeta: Path) -> tuple[Path, Estado]:
    try:
        return carpeta.resolve(), Estado.cargar(carpeta / "estado.json")
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        raise ErrorUso(f"en {carpeta} no hay ningún escaneo: su estado.json falta o está dañado") from None


def completo(estado: Estado) -> bool:
    return all(estado.hecha(f.clave) for f in elegir(FASES, Opciones(**estado.opciones)))


def recorrer(alcance: Alcance, estado: Estado, carpeta: Path, consola: Consola, al_empezar: Callable[[Contexto], object] = lambda _: None, cuentas: Sequence[Cuenta] = ()) -> bool:
    """Hace las fases que falten y deja el informe. Devuelve si llegó hasta el final.

    `al_empezar` recibe el contexto: quien quiera parar el escaneo desde otro hilo activa su `cancelado`.
    """
    with _en_exclusiva(carpeta):
        ctx = Contexto(alcance, Opciones(**estado.opciones), estado, carpeta, consola, cuentas)
        estado.fin = ""
        try:
            al_empezar(ctx)
            ctx.guardar()  # desde el principio hay algo que continuar
            ejecutar_fases(ctx, FASES)
            estado.fin = datetime.now().astimezone().isoformat(timespec="seconds")
        except (Cancelado, KeyboardInterrupt):
            ctx.cancelado.set()
        finally:
            ctx.cerrar()
        if previo := anterior(estado, carpeta):
            estado.comparar(previo)
            estado.anterior = previo.inicio
        ctx.guardar()
        informe.escribir(estado, carpeta)
        return bool(estado.fin)


def apodo(programa: str) -> str:
    """Nombre de carpeta: «Acme S.A. (México)» → «acme-s-a-mexico»."""
    plano = unicodedata.normalize("NFKD", programa).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "-", plano).strip("-")[:60] or "programa"


def _carpeta_nueva(base: Path) -> Path:
    nombre = f"{datetime.now():%Y-%m-%d_%H%M%S}"
    intento = 1
    while True:
        carpeta = base / (nombre if intento == 1 else f"{nombre}-{intento}")
        try:
            carpeta.mkdir(parents=True)
            return carpeta.resolve()
        except FileExistsError:
            intento += 1


@contextmanager
def _en_exclusiva(carpeta: Path) -> Iterator[None]:
    """Dos procesos sobre la misma carpeta se pisarían el estado."""
    with (carpeta / "alcance.txt").open() as cerrojo:
        try:
            fcntl.flock(cerrojo, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ErrorUso(f"el escaneo de {carpeta} sigue en marcha en otro proceso") from None
        yield


def anterior(estado: Estado, carpeta: Path) -> Estado | None:
    """El último escaneo terminado del mismo programa que miró, como poco, lo mismo que este."""
    def hechas(e: Estado) -> set[str]:
        return {clave for clave in e.fases if e.hecha(clave)}
    for otra in sorted((c for c in carpeta.parent.iterdir() if c.name < carpeta.name), reverse=True):
        with suppress(ErrorUso):
            previo = cargar(otra)[1]
            if previo.fin and previo.programa == estado.programa and hechas(estado) <= hechas(previo):
                return previo
    return None
