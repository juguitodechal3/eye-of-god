"""Lo que decides sobre cada fallo: que ya lo has reportado, que es falso, o una nota. Vale para todos los escaneos del mismo programa."""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Mapping
from dataclasses import asdict, dataclass, replace
from datetime import datetime
from pathlib import Path

from .modelo import Estado, Hallazgo, escribir_privado, limpiar

ESTADOS = ("reportado", "falso")
LARGO = 2000
_cerrojo = threading.Lock()  # la ventana puede marcar dos a la vez


@dataclass(frozen=True)
class Marca:
    estado: str = ""
    nota: str = ""
    cuando: str = ""


def _fichero(carpeta: Path) -> Path:
    return Path(carpeta).resolve().parent / "marcas.json"


def _abrir(fichero: Path) -> dict[str, Marca]:
    datos = json.loads(fichero.read_text(encoding="utf-8"))
    marcas = {clave: Marca(**m) for clave, m in datos.items()}
    if any(m.estado not in ("", *ESTADOS) or not isinstance(m.nota, str) for m in marcas.values()):
        raise ValueError("marcas que no se entienden")
    return marcas


def leer(carpeta: Path) -> dict[str, Marca]:
    """Por el identificador del fallo. Si el fichero no se entiende, como si no hubiera ninguna."""
    try:
        return _abrir(_fichero(carpeta))
    except (OSError, ValueError, TypeError, AttributeError):
        return {}


def version(carpeta: Path) -> int:
    """Cambia cada vez que se marca algo."""
    try:
        return _fichero(carpeta).stat().st_mtime_ns
    except OSError:
        return 0


def poner(carpeta: Path, clave: str, estado: str = "", nota: str = "") -> None:
    """Sin estado y sin nota, la quita."""
    if estado not in ("", *ESTADOS):
        raise ValueError(f"no existe la marca «{limpiar(estado, 40)}»")
    fichero = _fichero(carpeta)
    with _cerrojo:
        try:
            marcas = _abrir(fichero)
        except FileNotFoundError:
            marcas = {}
        except (OSError, ValueError, TypeError, AttributeError):
            os.replace(fichero, fichero.with_name("marcas.json.roto"))
            marcas = {}
        marcas.pop(clave, None)
        if nota := limpiar(nota, LARGO):
            marcas[clave] = Marca(estado, nota, _ahora())
        elif estado:
            marcas[clave] = Marca(estado, "", _ahora())
        escribir_privado(fichero, json.dumps({k: asdict(m) for k, m in marcas.items()}, ensure_ascii=False, indent=1))


def _ahora() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def sin_falsos(e: Estado, marcas: Mapping[str, Marca]) -> tuple[Estado, list[Hallazgo]]:
    """El escaneo sin lo que has descartado, y lo descartado aparte."""
    falsos = {clave for clave, m in marcas.items() if m.estado == "falso"} & set(e.hallazgos)
    if not falsos:
        return e, []
    return replace(e, hallazgos={k: h for k, h in e.hallazgos.items() if k not in falsos}), [h for h in e.ordenados() if h.id in falsos]


def buscar(e: Estado, numero: str) -> Hallazgo:
    """El fallo con ese número, o con ese principio de número."""
    numero = numero.strip().lower().removeprefix("#")
    vistos = [h for h in e.ordenados() if numero and h.id.startswith(numero)]
    if not vistos:
        raise ValueError(f"no hay ningún fallo con el número «{limpiar(numero, 40)}»: mira el informe, sale al lado de cada uno")
    if len(vistos) > 1:
        raise ValueError(f"hay {len(vistos)} fallos que empiezan por «{limpiar(numero, 40)}»: {', '.join(h.corto for h in vistos[:8])}")
    return vistos[0]
