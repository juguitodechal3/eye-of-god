"""Límite de ritmo por host y global, para no castigar a los objetivos."""

from __future__ import annotations

import threading
import time

RITMO_MINIMO = 0.5


class Cancelado(Exception):
    """El usuario ha interrumpido el trabajo."""


class Ritmo:
    def __init__(self, por_clave: float, total: float | None = None, cancelado: threading.Event | None = None,
                 reloj=time.monotonic):
        self._por_clave = por_clave
        self._intervalo_total = 1 / total if total else 0.0
        self._cancelado = cancelado or threading.Event()
        self._reloj = reloj
        self._cerrojo = threading.Lock()
        self._ritmos: dict[str, float] = {}
        self._proximo: dict[str, float] = {}
        self._proximo_total = 0.0

    def turno(self, clave: str) -> float:
        """Reserva el siguiente hueco y devuelve cuántos segundos faltan para él."""
        with self._cerrojo:
            ahora = self._reloj()
            del_host = max(ahora, self._proximo.get(clave, 0.0))
            self._proximo[clave] = del_host + 1 / self._ritmos.get(clave, self._por_clave)
            # El límite global se reserva aparte: un host frenado no detiene a los demás.
            de_todos = max(ahora, self._proximo_total)
            self._proximo_total = de_todos + self._intervalo_total
            return max(del_host, de_todos) - ahora

    def esperar(self, clave: str = "") -> None:
        if self._cancelado.wait(self.turno(clave)):
            raise Cancelado

    def frenar(self, clave: str, segundos: float) -> None:
        """El servidor pide calma (429/503): pausa ese host y reduce su ritmo a la mitad."""
        with self._cerrojo:
            self._proximo[clave] = max(self._proximo.get(clave, 0.0), self._reloj() + segundos)
            self._ritmos[clave] = max(self._ritmos.get(clave, self._por_clave) / 2, RITMO_MINIMO)
