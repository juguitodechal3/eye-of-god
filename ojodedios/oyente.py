"""Un servidor mínimo que solo apunta quién llama: así se sabe que alguien ha abierto una dirección que se dejó por ahí.

No sirve nada que haga algo ni guarda lo que le mandan. De cada visita se queda con su seña, de dónde viene y qué programa dice ser.
"""

from __future__ import annotations

import re
import secrets
import socket
import threading
from contextlib import suppress
from dataclasses import dataclass

TOPE = 4096
PACIENCIA = 5
A_LA_VEZ = 40
_SENA = re.compile(rb"ojo[0-9a-f]{12}")
_AGENTE = re.compile(rb"(?im)^user-agent:[ \t]*([^\r\n]{1,200})")
_HTTP = re.compile(rb"[A-Z]{3,8} ")
_LDAP = 0x30


@dataclass(frozen=True)
class Llamada:
    de: str
    como: str  # «HTTP» o «LDAP»
    con: str = ""  # el programa que dice ser


def eco(sena: str) -> str:
    """Lo que se le enseña a quien la abre. No lleva la seña dentro: una página que solo la repite no puede traerlo."""
    return f"visto-{sena[::-1]}"


class Oyente:
    def __init__(self, ip: str, puerto: int = 0):
        self.ip = ip
        self._escucha = _abrir(ip, puerto)
        self.puerto = self._escucha.getsockname()[1]
        self.sitio = f"{f'[{ip}]' if ':' in ip else ip}:{self.puerto}"
        self.abierto = True
        self._llamadas: dict[str, list[Llamada]] = {}
        self._cerrojo, self._hueco = threading.Lock(), threading.BoundedSemaphore(A_LA_VEZ)
        threading.Thread(target=self._atender, daemon=True).start()

    def cerrar(self) -> None:
        self.abierto = False
        with suppress(OSError):
            self._escucha.shutdown(socket.SHUT_RDWR)  # si no, quien está esperando una llamada no se entera
        self._escucha.close()

    def sena(self) -> str:
        """Una nueva, que solo conocerá la petición que la lleve."""
        nueva = f"ojo{secrets.token_hex(6)}"
        with self._cerrojo:
            self._llamadas[nueva] = []
        return nueva

    def url(self, sena: str) -> str:
        return f"http://{self.sitio}/{sena}"

    def llamadas(self, sena: str) -> list[Llamada]:
        with self._cerrojo:
            return list(self._llamadas.get(sena, ()))

    # ---- quien llama ---------------------------------------------------------

    def _atender(self) -> None:
        while self.abierto:
            try:
                canal, (de, *_) = self._escucha.accept()
            except OSError:
                return
            if self._hueco.acquire(blocking=False):
                threading.Thread(target=self._conversar, args=(canal, de), daemon=True).start()
            else:
                canal.close()

    def _conversar(self, canal: socket.socket, de: str) -> None:
        try:
            with suppress(OSError, IndexError), canal:
                canal.settimeout(PACIENCIA)
                datos = canal.recv(TOPE)
                if _HTTP.match(datos):
                    self._por_http(canal, de, datos)
                elif datos[0] == _LDAP:
                    self._por_ldap(canal, de, datos)
        finally:
            self._hueco.release()

    def _por_http(self, canal: socket.socket, de: str, datos: bytes) -> None:
        while b"\r\n\r\n" not in datos and len(datos) < TOPE and (mas := canal.recv(TOPE)):
            datos += mas
        ruta = datos.split(b"\r\n", 1)[0]
        agente = m[1].decode("utf-8", "replace") if (m := _AGENTE.search(datos)) else ""
        sena = self._apuntar(ruta, Llamada(de, "HTTP", agente))
        es_guion = b".js" in ruta
        cuerpo = b"" if es_guion or not sena else eco(sena).encode()
        canal.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/%s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (b"javascript" if es_guion else b"plain", len(cuerpo), cuerpo))

    def _por_ldap(self, canal: socket.socket, de: str, datos: bytes) -> None:
        """Primero se presenta y luego pregunta por un nombre, que es la seña. Se le dice que pase y que ese nombre no está."""
        canal.sendall(b"\x30\x0c\x02\x01%s\x61\x07\x0a\x01\x00\x04\x00\x04\x00" % datos[4:5])
        pregunta = canal.recv(TOPE)
        self._apuntar(pregunta, Llamada(de, "LDAP"))
        canal.sendall(b"\x30\x0c\x02\x01%s\x65\x07\x0a\x01\x20\x04\x00\x04\x00" % pregunta[4:5])

    def _apuntar(self, donde: bytes, llamada: Llamada) -> str:
        """La seña que lleva, si es una de las que se han dado."""
        sena = m[0].decode() if (m := _SENA.search(donde)) else ""
        with self._cerrojo:
            if sena not in self._llamadas:
                return ""
            self._llamadas[sena].append(llamada)
        return sena


def _abrir(ip: str, puerto: int) -> socket.socket:
    familia = socket.AF_INET6 if ":" in ip else socket.AF_INET
    try:
        return socket.create_server((ip, puerto), family=familia)
    except OSError:
        if not puerto:
            raise
        return socket.create_server(("", puerto), family=familia)  # la dirección es la del router, que trae aquí ese puerto
