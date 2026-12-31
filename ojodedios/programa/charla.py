"""Lo que se habla con el dios de cada escaneo. Contesta en su propio hilo, y la página pregunta cada poco qué lleva dicho."""

from __future__ import annotations

import logging
import threading
from dataclasses import asdict, dataclass
from pathlib import Path

from .. import gustos
from ..escaneo import ErrorUso, cargar
from ..oraculo import LARGA, ErrorOraculo, Oraculo

_registro = logging.getLogger("eyeofgod")


@dataclass
class Turno:
    quien: str  # el dios que contesta: se puede cambiar a mitad de una charla
    pregunta: str
    dicho: str = ""
    error: str = ""


class Charla:
    """Vive mientras el programa esté abierto: nada de lo hablado queda en el disco."""

    def __init__(self):
        self._cerrojo = threading.Lock()
        self._datos = threading.Lock()
        self._turnos: dict[Path, list[Turno]] = {}
        self._callar = threading.Event()
        self._hilo: threading.Thread | None = None
        self._piensa: Path | None = None  # sobre qué escaneo

    def preguntar(self, carpeta: Path, pregunta: object) -> None:
        """Sin pregunta, cuenta lo que ha visto. Si estaba con otra cosa, la deja."""
        if not isinstance(pregunta, str) or len(pregunta) > LARGA:
            raise ErrorUso(f"Pregúntalo con menos palabras: caben {LARGA} letras.")
        mios = gustos.cargar()
        if mios.voz == "nada":
            raise ErrorUso("Le has pedido que no hable. Puedes cambiarlo en «Personalizar».")
        carpeta, estado = cargar(carpeta)
        oraculo = Oraculo(estado, carpeta, mios)
        with self._cerrojo:
            self._acabar()
            with self._datos:
                turnos = self._turnos.setdefault(carpeta, [])
                antes = [(t.pregunta or "Cuéntame qué has visto.", t.dicho) for t in turnos if t.dicho and not t.error]
                turnos.append(turno := Turno(oraculo.dios.nombre, pregunta.strip()))
                self._callar, self._piensa = threading.Event(), carpeta
                callar = self._callar
            self._hilo = threading.Thread(target=self._contestar, args=(oraculo, turno, antes, callar), name="dios", daemon=True)
            self._hilo.start()

    def callar(self) -> None:
        with self._datos:
            self._callar.set()

    def cerrar(self) -> None:
        with self._cerrojo:
            self._acabar()

    def ver(self, carpeta: Path) -> dict:
        with self._datos:
            return {"turnos": [asdict(t) for t in self._turnos.get(carpeta, [])], "piensa": self._piensa == carpeta}

    def _acabar(self) -> None:
        with self._datos:
            self._callar.set()
            hilo = self._hilo
        if hilo:
            hilo.join(5)

    def _contestar(self, oraculo: Oraculo, turno: Turno, antes: list[tuple[str, str]], callar: threading.Event) -> None:
        try:
            for trozo in oraculo.responder(turno.pregunta, antes, callar):
                with self._datos:
                    if callar.is_set():
                        break
                    turno.dicho = trozo
        except ErrorOraculo as e:
            with self._datos:
                turno.error = str(e)
        except Exception:
            _registro.exception("el dios no ha podido contestar")
            with self._datos:
                turno.error = "Algo falló por dentro. Pregúntalo otra vez."
        finally:
            with self._datos:
                if self._callar is callar:
                    self._piensa = None
