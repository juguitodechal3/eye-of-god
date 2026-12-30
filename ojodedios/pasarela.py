"""Salida vigilada para un programa que abre sus propias conexiones.

nuclei decide a dónde conectarse: prueba otros puertos, sigue redirecciones y resuelve los
nombres por su cuenta. Aquí se le ofrecen un proxy SOCKS5 y un DNS en esta misma máquina, y
por ellos solo pasa lo que el alcance permite, comprobado en cada conexión.
"""

from __future__ import annotations

import ipaddress
import re
import select
import socket
import socketserver
import ssl
import threading
from collections.abc import Collection, Iterable, Iterator
from contextlib import contextmanager

from .alcance import es_ip, es_privada, normalizar_host
from .dns import ErrorDNS, leer_pregunta, responder
from .red import Cliente

CONECTAR, ABIERTA, PROHIBIDA, SIN_CONEXION = 1, 0, 2, 5
OCIOSA = 60  # segundos sin tráfico tras los que se corta una conexión
_A_PELO = re.compile(rb"[A-Z]{3,10} \S+ HTTP/1\.")
_PARA = re.compile(rb"(?i)\r\nhost:[ \t]*([^\s:]+)")


class _Proxy(socketserver.ThreadingTCPServer):
    daemon_threads, block_on_close, request_queue_size = True, False, 512

    def handle_error(self, *_):
        pass  # quien pregunta colgó o no habla SOCKS: no hay a quién contestar


class _Nombres(socketserver.ThreadingUDPServer):
    daemon_threads, block_on_close = True, False

    def handle_error(self, *_):
        pass


class Pasarela:
    def __init__(self, cliente: Cliente, ajenos: Iterable[str] = (), cifrados: Collection[tuple[str, int]] = (), solo_privadas: bool = False):
        self.cliente = cliente
        self.ajenos = frozenset(ajenos)  # servidores de terceros a los que también se puede llegar
        self.cifrados = cifrados  # (IP, puerto) donde se sabe que solo entienden https
        self.solo_privadas = solo_privadas  # para lo que cambia cosas: a internet no sale
        self.conexiones = 0
        self.rechazos: set[str] = set()
        self._dadas: dict[str, set[str]] = {}  # IP → nombres por los que se ha dado aquí
        self._vivas: set[socket.socket] = set()
        self._cerrojo = threading.Lock()
        self._servidores = [_Proxy(("127.0.0.1", 0), lambda entrada, *_: self._atender(entrada)),
                            _Nombres(("127.0.0.1", 0), lambda pedido, origen, _: pedido[1].sendto(self._contestar(pedido[0]), origen))]
        puerto_proxy, puerto_dns = (s.server_address[1] for s in self._servidores)
        self.proxy, self.dns = f"socks5://127.0.0.1:{puerto_proxy}", f"127.0.0.1:{puerto_dns}"
        for s in self._servidores:
            threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def __enter__(self) -> Pasarela:
        return self

    def __exit__(self, *_) -> None:
        self.cerrar()

    def cerrar(self) -> None:
        for s in self._servidores:
            s.shutdown()
            s.server_close()
        with self._cerrojo:
            for conexion in self._vivas:
                _cortar(conexion)

    # ---- decisiones --------------------------------------------------------

    def destinos(self, host: str, puerto: int) -> list[str]:
        """IP a las que hay que conectar para llegar a este host. Ninguna si no está permitido."""
        host = normalizar_host(host) or ""
        if not es_ip(host):
            return self._ips(host, puerto)
        return [host] if any(host in self._ips(nombre, puerto) for nombre in (host, *self._dadas.get(host, ()))) else []

    def _ips(self, host: str, puerto: int | None = None) -> list[str]:
        alcance = self.cliente.alcance
        ajeno = host in self.ajenos
        # De un sitio con rutas vetadas no pasa nada: desde aquí no se ve qué ruta se pide.
        if not host or not ajeno and (not alcance.permite(host, puerto) or puerto is not None and alcance.limita_rutas(host, puerto)):
            return []
        try:
            ips = [host] if es_ip(host) else self.cliente.resolutor.ips(host)
        except ErrorDNS:
            return []
        return [ip for ip in ips if (ipaddress.ip_address(ip).is_global if ajeno else alcance.permite_ip(ip, puerto) and (not self.solo_privadas or es_privada(ip)))]

    # ---- DNS ---------------------------------------------------------------

    def _contestar(self, paquete: bytes) -> bytes:
        nombre, tipo = leer_pregunta(paquete)
        ips = self._ips(normalizar_host(nombre) or "")
        with self._cerrojo:
            for ip in ips:
                self._dadas.setdefault(ip, set()).add(nombre)
        return responder(paquete, [ip for ip in ips if tipo == ("AAAA" if ":" in ip else "A")], existe=bool(ips))

    # ---- SOCKS5 ------------------------------------------------------------

    def _atender(self, entrada: socket.socket) -> None:
        entrada.settimeout(OCIOSA)
        version, metodos = _leer(entrada, 2)
        if version != 5:
            return
        _leer(entrada, metodos)
        entrada.sendall(b"\5\0")
        _, orden, _, clase = _leer(entrada, 4)
        if clase == 3:
            host = _leer(entrada, _leer(entrada, 1)[0]).decode("ascii", "replace")
        else:
            host = str(ipaddress.ip_address(_leer(entrada, 16 if clase == 4 else 4)))
        puerto = int.from_bytes(_leer(entrada, 2), "big")

        ips = self.destinos(host, puerto) if orden == CONECTAR and puerto else []
        if not ips:
            with self._cerrojo:
                self.rechazos.add(f"{host}:{puerto}")
            return _decir(entrada, PROHIBIDA)
        try:
            salida = self.cliente.tubo(host, puerto, ips)
        except OSError:
            return _decir(entrada, SIN_CONEXION)
        with self._cerrojo:
            self.conexiones += 1
        with self._viva(entrada, salida):
            _decir(entrada, ABIERTA)
            # En https nunca habla antes el servidor: se puede esperar a ver qué dice el programa.
            primero = entrada.recv(65_536) if any((ip, puerto) in self.cifrados for ip in ips) else b""
            if not _A_PELO.match(primero):
                salida.sendall(primero)
                vuelta = threading.Thread(target=_copiar, args=(salida, entrada), daemon=True)
                vuelta.start()
                _copiar(entrada, salida)
                return vuelta.join()
            cifrada = self.cliente.cifrar(salida, self._nombre(primero, host, puerto))
        with self._viva(entrada, cifrada):
            cifrada.sendall(primero)
            _relevar(entrada, cifrada)

    def _nombre(self, peticion: bytes, host: str, puerto: int) -> str:
        """Por quién se pregunta, si se puede decir. Vacío si no es un nombre o no está permitido."""
        dicho = _PARA.search(peticion)
        nombre = normalizar_host(dicho[1].decode("ascii", "replace") if dicho else host) or ""
        return nombre if nombre and not es_ip(nombre) and self._ips(nombre, puerto) else ""

    @contextmanager
    def _viva(self, entrada: socket.socket, salida: socket.socket) -> Iterator[None]:
        """Mientras dura, al cerrar la pasarela se corta."""
        with salida:
            salida.settimeout(OCIOSA)
            with self._cerrojo:
                self._vivas |= {entrada, salida}
            try:
                yield
            finally:
                with self._cerrojo:
                    self._vivas -= {entrada, salida}


def _decir(entrada: socket.socket, codigo: int) -> None:
    entrada.sendall(bytes([5, codigo, 0, 1]) + bytes(6))


def _leer(conexion: socket.socket, n: int) -> bytes:
    datos = b""
    while len(datos) < n:
        trozo = conexion.recv(n - len(datos))
        if not trozo:
            raise EOFError
        datos += trozo
    return datos


def _copiar(de: socket.socket, a: socket.socket) -> None:
    """Pasa lo que llegue hasta que se acabe, y avisa al otro lado de que no hay más. Si algo falla, corta los dos."""
    try:
        while datos := de.recv(65_536):
            a.sendall(datos)
        a.shutdown(socket.SHUT_WR)
    except OSError:
        _cortar(de)
        _cortar(a)


def _relevar(entrada: socket.socket, cifrada: ssl.SSLSocket) -> None:
    """Como dos `_copiar`, pero en un solo hilo: una conexión cifrada no se puede leer y escribir a la vez."""
    abierta = True
    while True:
        listas = [cifrada] if cifrada.pending() else select.select([cifrada, *([entrada] if abierta else [])], [], [], OCIOSA)[0]
        if not listas:
            return
        if cifrada in listas:
            if not (datos := cifrada.recv(65_536)):
                return
            entrada.sendall(datos)
        if entrada in listas:
            if datos := entrada.recv(65_536):
                cifrada.sendall(datos)
            else:
                abierta = False  # ya no pide más, pero puede faltar la respuesta


def _cortar(conexion: socket.socket) -> None:
    try:
        conexion.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass  # ya estaba cerrada
