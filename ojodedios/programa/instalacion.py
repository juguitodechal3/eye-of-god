"""El programa en el menú del escritorio y en la terminal, solo para quien lo instala: no hace falta ser administrador."""

from __future__ import annotations

import os
import re
from contextlib import suppress
from importlib import resources
from pathlib import Path

from .. import informe
from ..informe.texto import PROGRAMA
from . import ID

ENTRADA = """\
[Desktop Entry]
Type=Application
Name=Eye of God
GenericName=Reconocimiento y vulnerabilidades
Comment=Mira una IP o un dominio de pies a cabeza y busca sus fallos
Keywords=recon;pentest;hacking;htb;bug bounty;ojo;dios;
Categories=System;Security;
Exec={orden} abrir
TryExec={ruta}
Icon={id}
StartupWMClass={id}
Terminal=false
"""


def instalar() -> list[Path]:
    """Lo que ha escrito. La orden de la terminal no se pone si ya hay otra que se llame igual."""
    entrada, icono, enlace = _sitios()
    for fichero, texto in ((icono, resources.files(informe).joinpath("icono.svg").read_text(encoding="utf-8")), (entrada, ENTRADA.format(orden=_orden(PROGRAMA), ruta=_escapar(str(PROGRAMA)), id=ID))):
        fichero.parent.mkdir(parents=True, exist_ok=True)
        fichero.write_text(texto, encoding="utf-8")
    if not _libre(enlace):
        return [entrada, icono]
    enlace.parent.mkdir(parents=True, exist_ok=True)
    enlace.unlink(missing_ok=True)
    enlace.symlink_to(PROGRAMA)
    return [entrada, icono, enlace]


def desinstalar() -> list[Path]:
    """Lo que ha quitado."""
    entrada, icono, enlace = _sitios()
    quitados = [f for f in (entrada, icono, enlace) if os.path.lexists(f) and (f != enlace or _libre(enlace))]
    for fichero in quitados:
        fichero.unlink()
    with suppress(OSError):  # las carpetas que se queden vacías; las que no, se quedan
        for carpeta in icono.parents[:4]:
            carpeta.rmdir()
    return quitados


def enlace() -> Path:
    return Path.home() / ".local/bin" / PROGRAMA.name


def _sitios() -> tuple[Path, Path, Path]:
    datos = Path(os.environ.get("XDG_DATA_HOME", ""))
    if not datos.is_absolute():
        datos = Path.home() / ".local/share"
    return datos / f"applications/{ID}.desktop", datos / f"icons/hicolor/scalable/apps/{ID}.svg", enlace()


def _libre(enlace: Path) -> bool:
    """No hay nada, o hay un enlace a este programa: también si apunta a donde estaba antes de moverlo."""
    if not enlace.is_symlink():
        return not enlace.exists()
    return enlace.resolve() == PROGRAMA or (not enlace.exists() and enlace.readlink().name == PROGRAMA.name)


def _escapar(texto: str) -> str:
    return texto.replace("\\", "\\\\")


def _orden(ruta: Path) -> str:
    """Una ruta en la línea «Exec»: entre comillas, y escapada una vez por las comillas y otra por ser un valor de la entrada."""
    return '"{}"'.format(_escapar(re.sub(r'(["`$\\])', r"\\\1", str(ruta))).replace("%", "%%"))
