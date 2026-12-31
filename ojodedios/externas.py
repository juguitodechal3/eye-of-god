"""Herramientas externas que refuerzan al motor propio cuando están instaladas."""

from __future__ import annotations

import os
import resource
import select
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import suppress
from dataclasses import dataclass
from functools import cache

from .ritmo import Cancelado


@dataclass(frozen=True)
class Externa:
    nombre: str
    aporta: str
    sin_ella: str
    web: str


CABE = 500 * 1024 * 1024  # lo más que puede escribir en cada fichero, lo que imprime incluido
CATALOGO = [
    Externa("subfinder", "más subdominios, sobre todo si le configuras claves de API", "se usan las 9 fuentes públicas incluidas", "https://github.com/projectdiscovery/subfinder"),
    Externa("nmap", "servicio y versión de cada puerto abierto", "solo se lee el saludo que da cada puerto", "https://nmap.org"),
    Externa("smbmap", "carpetas compartidas de Windows y qué se puede hacer en cada una", "de los Windows solo se sabe lo que dicen al saludar", "https://github.com/ShawnDEvans/smbmap"),
    Externa("smbclient", "los ficheros que hay dentro de esas carpetas", "se sabe qué carpetas hay, no lo que guardan", "https://www.samba.org"),
    Externa("enum4linux-ng", "usuarios, grupos y política de contraseñas de los Windows", "los usuarios salen solo de LDAP, Kerberos y SNMP", "https://github.com/cddmp/enum4linux-ng"),
    Externa("netexec", "carpetas, usuarios, grupos y política de contraseñas de los Windows (es el CrackMapExec de ahora); aquí solo mira", "de los Windows se sabe lo que digan smbmap y enum4linux-ng", "https://github.com/Pennyw0rth/NetExec"),
    Externa("rsync", "los ficheros de las carpetas de rsync abiertas", "se sabe qué carpetas hay, no lo que guardan", "https://rsync.samba.org"),
    Externa("ffuf", "diccionarios grandes de rutas, también dentro de cada carpeta que aparece: en laboratorios y con --profundo", "se prueban solo las rutas de interés incluidas", "https://github.com/ffuf/ffuf"),
    Externa("nuclei", "miles de comprobaciones de CVE y malas configuraciones", "se hacen solo las comprobaciones propias", "https://github.com/projectdiscovery/nuclei"),
]
_vivos: set[subprocess.Popen] = set()
_cerrojo = threading.Lock()


@dataclass
class Salida:
    codigo: int
    texto: str = ""
    error: str = ""
    agotada: bool = False


def instalada(nombre: str) -> str:
    return shutil.which(nombre) or ""


@cache
def _atado() -> tuple[str, ...]:
    """Prefijo para que el sistema mate al programa si a este proceso lo matan sin darle tiempo a pararlo."""
    prefijo = ("setpriv", "--pdeathsig", "KILL")
    try:
        return prefijo if subprocess.run([*prefijo, "true"], capture_output=True, timeout=5).returncode == 0 else ()
    except (OSError, subprocess.TimeoutExpired):
        return ()


class _Lector:
    """Entrega las líneas de un fichero según otro programa las va escribiendo."""

    def __init__(self, fichero, entregar: Callable[[str], object] | None, corte: bytes = b"\n"):
        self._fd, self._entregar, self._corte, self._leido, self._resto = fichero.fileno(), entregar, corte, 0, b""

    def mirar(self, final: bool = False) -> None:
        if not self._entregar:
            return
        while trozo := os.pread(self._fd, 1 << 20, self._leido):  # sin mover la posición, que comparte con quien escribe
            self._leido += len(trozo)
            self._resto += trozo
        *lineas, self._resto = self._resto.split(self._corte)
        if final and self._resto:
            lineas, self._resto = [*lineas, self._resto], b""
        for linea in lineas:
            self._entregar(linea.decode("utf-8", "replace"))


def ejecutar(orden: list[str], tiempo: float, cancelado: threading.Event,
             al_salir: Callable[[str], object] | None = None, al_avisar: Callable[[str], object] | None = None, corte: bytes = b"\n", cabe: int = CABE,
             entorno: dict[str, str] | None = None) -> Salida:
    """Ejecuta un programa sin intérprete de órdenes. Si tarda de más, lo termina con todos sus hijos.

    `al_salir` y `al_avisar` reciben cada línea de su salida y de sus errores en cuanto las escribe. Los errores
    se parten por `corte`: hay quien los escribe seguidos, sin saltos de línea. Ningún fichero que escriba pasa de `cabe`.
    `entorno` son las variables que se le cambian.
    """
    if cancelado.is_set():
        raise Cancelado
    with tempfile.TemporaryFile() as salida, tempfile.TemporaryFile() as error:
        try:
            proceso = subprocess.Popen([*_atado(), *orden], stdin=subprocess.DEVNULL, stdout=salida, stderr=error, start_new_session=True, env={**os.environ, **(entorno or {})})
        except OSError as e:
            return Salida(127, error=str(e))
        with suppress(OSError):  # ya ha terminado
            resource.prlimit(proceso.pid, resource.RLIMIT_FSIZE, (cabe, cabe))
        with _cerrojo:
            _vivos.add(proceso)
        limite, agotada = time.monotonic() + tiempo, False
        lectores = [_Lector(salida, al_salir), _Lector(error, al_avisar, corte)]
        try:
            while proceso.poll() is None:
                if cancelado.wait(0.1):
                    raise Cancelado
                for lector in lectores:
                    lector.mirar()
                if time.monotonic() > limite:
                    agotada = True
                    break
        finally:
            _terminar(proceso)
            with _cerrojo:
                _vivos.discard(proceso)
            for lector in lectores:
                lector.mirar(final=True)
        salida.seek(0)
        error.seek(0)
        return Salida(proceso.returncode, salida.read().decode("utf-8", "replace"), error.read().decode("utf-8", "replace"), agotada)


def lineas(orden: list[str], entrada: str, callar: threading.Event, tiempo: float, **opciones) -> Iterator[str]:
    """Le da un texto a un programa y entrega cada línea que contesta en cuanto la escribe. Al dejar de leer, se para. TimeoutError si no acaba."""
    limite, resto = time.monotonic() + tiempo, b""
    with tempfile.TemporaryFile() as dentro:
        dentro.write(entrada.encode("utf-8", "replace"))
        dentro.seek(0)
        proceso = subprocess.Popen([*_atado(), *orden], stdin=dentro, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True, **opciones)
        with _cerrojo:
            _vivos.add(proceso)
        try:
            while not callar.is_set():
                if time.monotonic() > limite:
                    raise TimeoutError
                if not select.select([proceso.stdout], [], [], 0.1)[0]:
                    continue
                if not (trozo := os.read(proceso.stdout.fileno(), 1 << 16)):
                    break
                *enteras, resto = (resto + trozo).split(b"\n")
                yield from (linea.decode("utf-8", "replace") for linea in enteras)
            if resto:
                yield resto.decode("utf-8", "replace")
        finally:
            _terminar(proceso)
            proceso.stdout.close()
            with _cerrojo:
                _vivos.discard(proceso)


def _terminar(proceso: subprocess.Popen) -> None:
    for senal in (signal.SIGTERM, signal.SIGKILL):
        if proceso.poll() is not None:
            return
        try:
            os.killpg(proceso.pid, senal)
            proceso.wait(2)
        except ProcessLookupError:
            return
        except subprocess.TimeoutExpired:
            continue


def parar_todo() -> None:
    """Mata sin esperar lo que siga en marcha, para que nada quede enviando tráfico al salir."""
    with _cerrojo:
        procesos = list(_vivos)
    for proceso in procesos:
        if proceso.poll() is None:
            with suppress(ProcessLookupError):
                os.killpg(proceso.pid, signal.SIGKILL)
