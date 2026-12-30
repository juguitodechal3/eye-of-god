"""Barrido de puertos TCP: lanza conexiones sin esperar a que contesten y va atendiendo a las que lo hacen.

Con un hilo por conexión, los 65 535 puertos de una máquina que está al otro lado de una VPN llevarían media hora.
"""

from __future__ import annotations

import errno
import resource
import selectors
import socket
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from .ritmo import Cancelado, Ritmo

EN_VUELO = 4000
ESPERA = 2.5  # al segundo de no recibir nada, el sistema vuelve a llamar él solo: da tiempo a perder un paquete
MUESTRA = 1000  # con tantos ya se sabe si dice que sí a todo
MARGEN = 0.01  # el reloj de la espera no es más fino: a mucho ritmo, salen de unas pocas en unas pocas


@dataclass
class Resultado:
    abiertos: list[int] = field(default_factory=list)
    cerrados: int = 0  # los que rechazan: hay alguien
    callados: int = 0
    fingidos: bool = False  # abre casi todos: contesta un cortafuegos por ellos

    @property
    def probados(self) -> int:
        return len(self.abiertos) + self.cerrados + self.callados


class Vuelo:
    """Una conexión a medias."""

    def __init__(self, ip: str, puerto: int):
        self.puerto, self.limite, self.acabado = puerto, 0.0, False
        self.enchufe = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM)
        self.enchufe.setblocking(False)
        self.error = self.enchufe.connect_ex((ip, puerto))

    def estado(self) -> bool | None:
        """Abierto, cerrado o, si lo que ha llegado no lo dice, None. Se pregunta cuando ya ha contestado."""
        error = self.enchufe.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) or (self.error if self.error != errno.EINPROGRESS else 0)
        if error:
            return False if error == errno.ECONNREFUSED else None
        return self.enchufe.getsockname() != self.enchufe.getpeername()  # en la propia máquina, a veces una conexión da consigo misma


def barrer(ip: str, puertos: Iterable[int], ritmo: Ritmo, cancelado: threading.Event, espera: float = ESPERA,
           al_avanzar: Callable[[int], None] = lambda hechos: None) -> Resultado:
    r = Resultado()
    mudos = _vuelta(ip, puertos, ritmo, cancelado, espera, r, al_avanzar)
    if mudos and len(mudos) <= r.cerrados and not r.fingidos:  # si suele rechazar, un silencio es raro: puede ser un paquete perdido
        mudos = _vuelta(ip, mudos, ritmo, cancelado, espera, r, al_avanzar)
    r.callados = len(mudos)
    r.abiertos.sort()
    return r


def _vuelta(ip: str, puertos: Iterable[int], ritmo: Ritmo, cancelado: threading.Event, espera: float, r: Resultado,
            al_avanzar: Callable[[int], None]) -> list[int]:
    """Prueba cada puerto una vez. Devuelve los que no han contestado."""
    faltan, en_vuelo, mudos = iter(puertos), deque(), []
    tope, volando, avisado = _tope(), 0, 0.0
    siguiente, salida = next(faltan, None), time.monotonic() + ritmo.turno(ip)
    selector = selectors.DefaultSelector()

    def acabar(vuelo: Vuelo, abierto: bool | None) -> None:
        nonlocal volando
        if vuelo.error == errno.EINPROGRESS:
            selector.unregister(vuelo.enchufe)
        vuelo.enchufe.close()
        vuelo.acabado, volando = True, volando - 1
        if abierto:
            r.abiertos.append(vuelo.puerto)
        elif abierto is None:
            mudos.append(vuelo.puerto)
        else:
            r.cerrados += 1

    try:
        while siguiente is not None or volando:
            if cancelado.is_set():
                raise Cancelado
            ahora = time.monotonic()
            while siguiente is not None and volando < tope and salida <= ahora + MARGEN:
                try:
                    vuelo = Vuelo(ip, siguiente)
                except OSError:  # no quedan descriptores: cuando vuelvan unos cuantos
                    if not volando:
                        raise
                    tope = volando
                    break
                vuelo.limite, volando = ahora + espera, volando + 1
                en_vuelo.append(vuelo)
                if vuelo.error == errno.EINPROGRESS:
                    selector.register(vuelo.enchufe, selectors.EVENT_WRITE, vuelo)
                else:
                    acabar(vuelo, vuelo.estado())
                siguiente = next(faltan, None)
                salida = ahora + ritmo.turno(ip)
            hasta = min([en_vuelo[0].limite if en_vuelo else salida, *([salida] if siguiente is not None and volando < tope else [])])
            for clave, _ in selector.select(min(0.2, max(0.0, hasta - time.monotonic()))):
                acabar(clave.data, clave.data.estado())
            ahora = time.monotonic()
            while en_vuelo and (en_vuelo[0].acabado or en_vuelo[0].limite <= ahora):
                if not (vuelo := en_vuelo.popleft()).acabado:
                    acabar(vuelo, None)
            if ahora - avisado > 0.2:
                avisado = ahora
                al_avanzar(r.probados + len(mudos))
            if (hechos := r.probados + len(mudos)) >= MUESTRA and len(r.abiertos) > hechos * 0.6:
                r.fingidos = True
                break
    finally:
        for vuelo in en_vuelo:
            vuelo.enchufe.close()
        selector.close()
    return mudos


def _tope() -> int:
    """Cuántas conexiones caben a la vez en los ficheros que el sistema deja abrir."""
    blando, duro = resource.getrlimit(resource.RLIMIT_NOFILE)
    quiero = EN_VUELO * 4 + 1000
    if blando != resource.RLIM_INFINITY and blando < quiero:
        nuevo = quiero if duro == resource.RLIM_INFINITY else min(duro, quiero)
        resource.setrlimit(resource.RLIMIT_NOFILE, (nuevo, duro))
        blando = nuevo
    return EN_VUELO if blando == resource.RLIM_INFINITY else min(EN_VUELO, max(50, (blando - 300) // 4))
