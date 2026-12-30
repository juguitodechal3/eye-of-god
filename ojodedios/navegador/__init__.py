"""Un navegador de verdad que no se ve, para lo que solo existe cuando se ejecuta el JavaScript.

Va en otro proceso y en una pantalla inventada. Todo lo que pide pasa por la pasarela, así que
una página no puede llevarlo fuera del alcance. No pulsa nada ni guarda nada en el disco.
"""

from __future__ import annotations

import itertools
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import Future
from concurrent.futures import TimeoutError as Tarde
from contextlib import suppress
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from urllib.parse import urlsplit

from ..alcance import normalizar_host
from ..pasarela import Pasarela
from ..red import Cliente
from ..ritmo import Cancelado
from ..sesion import Sesion

PLAZO = 12  # segundos por página
ARRANQUE = 15
A_LA_VEZ = 3
RAIZ = Path(__file__).resolve().parents[2]
# Las páginas que montan su aplicación con una biblioteca de aquí no se verían sin ella. No se les pide nada más.
BIBLIOTECAS = ("cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "ajax.googleapis.com", "code.jquery.com", "stackpath.bootstrapcdn.com", "maxcdn.bootstrapcdn.com", "esm.sh")


class SinNavegador(Exception):
    """Aquí no se puede abrir. El texto dice qué falta."""


@dataclass
class Visita:
    url: str = ""  # donde ha acabado
    titulo: str = ""
    html: str = ""  # la página ya montada
    pedidas: list[tuple[str, str]] = field(default_factory=list)  # método y dirección de todo lo que ha pedido
    avisos: list[str] = field(default_factory=list)  # lo que dicen sus ventanas de aviso
    molde: list[str] = field(default_factory=list)  # lo que alguien le ha añadido a Object.prototype, de donde salen todos los objetos
    error: str = ""


@cache
def _sin_piezas() -> str:
    codigo = "import gi; gi.require_version('Gtk', '4.0'); gi.require_version('WebKit', '6.0'); gi.require_version('Soup', '3.0')"
    return "faltan PyGObject o WebKitGTK 6" if subprocess.run([sys.executable, "-c", codigo], capture_output=True, stdin=subprocess.DEVNULL).returncode else ""


def falta() -> str:
    """Lo que falta para poder usarlo, o nada."""
    return "falta gtk4-broadwayd, que viene con GTK 4" if not shutil.which("gtk4-broadwayd") else _sin_piezas()


class Navegador:
    def __init__(self, cliente: Cliente):
        self.cliente = cliente
        self._numeros, self._pendientes = itertools.count(1), {}
        self._cerrojo = threading.Lock()
        self._pasarela: Pasarela | None = None
        self._proceso: subprocess.Popen | None = None

    def __enter__(self) -> Navegador:
        if motivo := falta():
            raise SinNavegador(motivo)
        self._carpeta = tempfile.TemporaryDirectory(prefix="ojo", dir="/tmp" if os.access("/tmp", os.W_OK) else None, ignore_cleanup_errors=True)
        self._pasarela = Pasarela(self.cliente, BIBLIOTECAS)
        casa = Path(self._carpeta.name)
        # Con todo suyo y de usar y tirar: ni tu escritorio, ni tu sonido, ni tus ajustes, ni tu carpeta personal.
        entorno = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL", "PYTHONPATH", "PYTHONDONTWRITEBYTECODE")} | {
            "HOME": str(casa), "XDG_RUNTIME_DIR": str(casa), "GDK_BACKEND": "broadway", "BROADWAY_DISPLAY": ":7", "GTK_A11Y": "none", "GSETTINGS_BACKEND": "memory",
            "DBUS_SESSION_BUS_ADDRESS": "disabled:", "PULSE_SERVER": f"unix:{casa}/nadie", "GST_PLUGIN_FEATURE_RANK": "alsasink:NONE"}
        self._proceso = subprocess.Popen([sys.executable, "-m", "ojodedios.navegador", self._pasarela.proxy, self.cliente.cabeceras.get("User-Agent", ""), str(A_LA_VEZ)],
                                         cwd=RAIZ, env=entorno, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
        listo = self._pendientes[0] = Future()
        threading.Thread(target=self._escuchar, daemon=True).start()
        try:
            if motivo := self._esperar(listo, ARRANQUE).get("falta"):
                raise SinNavegador(motivo)
        except BaseException as e:
            self.cerrar()
            raise SinNavegador("no llega a arrancar") from e if isinstance(e, Tarde) else e
        return self

    def __exit__(self, *_) -> None:
        self.cerrar()

    def cerrar(self) -> None:
        if self._proceso:
            with suppress(ProcessLookupError):
                os.killpg(self._proceso.pid, signal.SIGKILL)
            self._proceso.wait()
            for tuberia in (self._proceso.stdin, self._proceso.stdout):
                with suppress(OSError):
                    tuberia.close()
            self._proceso = None
        if self._pasarela:
            self._pasarela.cerrar()
            self._pasarela = None
            self._carpeta.cleanup()

    @property
    def rechazos(self) -> set[str]:
        return set(self._pasarela.rechazos) if self._pasarela else set()

    def visitar(self, url: str, sesion: Sesion | None = None, foto: Path | None = None, formulario: str = "") -> Visita | None:
        """La página tal como queda. `formulario` son los datos de un POST. Nada si no está en el alcance."""
        if not self.cliente.alcance.permite_url(url):
            return None
        numero = next(self._numeros)
        propias = {k: v for k, v in self.cliente.cabeceras.items() if k not in ("User-Agent", "Accept", "Accept-Encoding")}
        propias |= {k: v for k, v in (sesion.cabeceras(url) if sesion else {}).items() if k != "Cookie"}
        orden = {"numero": numero, "url": url, "foto": str(foto or ""), "plazo": PLAZO, "cabeceras": propias, "formulario": formulario,
                 "de": f"{urlsplit(url).netloc} {sesion.nombre if sesion else ''}", "galletas": sesion.para_el_navegador(url) if sesion else []}
        futuro = Future()
        with self._cerrojo:
            if not self._proceso or self._proceso.poll() is not None:
                return Visita(url, error="el navegador se ha cerrado")
            self._pendientes[numero] = futuro
            try:
                self._proceso.stdin.write(json.dumps(orden).encode() + b"\n")
                self._proceso.stdin.flush()
            except OSError:
                return Visita(url, error="el navegador se ha cerrado")
        try:
            dicho = self._esperar(futuro, PLAZO * 4 * A_LA_VEZ)
        except Tarde:
            return Visita(url, error="no contesta")
        finally:
            self._pendientes.pop(numero, None)
        visita = Visita(dicho.get("url") or url, dicho.get("titulo", ""), dicho.get("html", ""), [tuple(p) for p in dicho.get("pedidas", ())], dicho.get("avisos", []), dicho.get("molde", []), dicho.get("error", ""))
        self._apuntar(visita)
        return visita

    def _apuntar(self, visita: Visita) -> None:
        """Las que ha hecho él cuentan como las demás: se escriben, y se descansa lo que habrían tardado."""
        for metodo, url in visita.pedidas:
            if url.startswith(("http:", "https:")) and self.cliente.alcance.permite_url(url):
                self.cliente.apuntar(metodo, url, "navegador")
                self.cliente.ritmo.esperar(self.cliente.servidor(normalizar_host(urlsplit(url).hostname) or ""))

    def _esperar(self, futuro: Future, plazo: float) -> dict:
        for _ in range(int(plazo / 0.1)):
            if self.cliente.cancelado.is_set():
                raise Cancelado
            with suppress(Tarde):
                return futuro.result(0.1)
        raise Tarde

    def _escuchar(self) -> None:
        proceso = self._proceso
        with suppress(ValueError, OSError):  # al cerrar se queda sin tubería
            for linea in proceso.stdout:
                try:
                    dicho = json.loads(linea)
                except ValueError:
                    continue
                if (futuro := self._pendientes.get(dicho.get("numero"))) and not futuro.done():
                    futuro.set_result(dicho)
        for futuro in list(self._pendientes.values()):
            if not futuro.done():
                futuro.set_result({"falta": "se cierra nada más abrirse", "error": "el navegador se ha cerrado"})
