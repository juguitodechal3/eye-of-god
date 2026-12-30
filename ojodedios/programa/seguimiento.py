"""Lo que la ventana cuenta de un escaneo mientras trabaja."""

from __future__ import annotations

import threading
import time
from collections import Counter, deque
from contextlib import suppress

from ..alcance import es_ip
from ..consola import Consola
from ..informe.texto import duracion, fallos_de, frase
from ..modelo import SEVERIDADES, Estado, Hallazgo, cuenta, enumera, limpiar
from ..motor import Fase
from ..prioridad import Activo, ordenar

ULTIMAS = 24  # peticiones que se enseñan: con ellas se escribe el halo del ojo
FICHAS = 6


class Seguimiento(Consola):
    """Ocupa el sitio de la terminal: lo escriben los hilos del escaneo y lo lee el del servidor."""

    def __init__(self, estado: Estado, fases: list[Fase]):
        super().__init__(silenciosa=True)
        self._estado = estado
        self._datos = threading.Lock()
        previas = [estado.fases.get(f.clave, {}) if estado.hecha(f.clave) else {} for f in fases]
        self._fases = [{"titulo": f.titulo, "estado": p.get("estado", "espera"), "resumen": p.get("resumen", ""), "duracion": duracion(p["segundos"]) if p else ""} for f, p in zip(fases, previas)]
        self._curso: int | None = None
        self._avance: dict | None = None
        self._inicio, self._previos, self._final = time.monotonic(), sum(p.get("segundos", 0) for p in previas), 0.0
        self._peticiones, self._ultimas = estado.peticiones, deque(maxlen=ULTIMAS)
        self._severidades: Counter[str] = Counter()
        self._hallazgos: list[dict] = []
        self._hosts = _fichas(estado)
        for h in estado.ordenados():
            self.hallazgo(h)

    # ---- lo que va pasando -------------------------------------------------

    def fase(self, numero: int, total: int, titulo: str) -> None:
        with self._datos:
            self._curso, self._avance = numero - 1, None
            self._fases[self._curso] |= {"estado": "curso", "resumen": "", "duracion": ""}

    def fin_fase(self, resumen: str, segundos: float, estado: str = "hecha") -> None:
        hosts = _fichas(self._estado)
        with self._datos:
            self._fases[self._curso] |= {"estado": estado, "resumen": limpiar(resumen), "duracion": duracion(segundos)}
            self._curso, self._avance, self._hosts = None, None, hosts or self._hosts

    def avance(self, titulo: str, hechos: int = 0, total: int = 0, detalle: str = "") -> None:
        with self._datos:
            self._avance = {"titulo": limpiar(titulo, 80), "hechos": hechos, "total": total, "detalle": limpiar(detalle, 80)}

    def peticion(self, metodo: str, url: str, resultado: object) -> None:
        linea = f"{metodo} {limpiar(url.partition('://')[2] or url, 80)} {limpiar(str(resultado), 30)}"
        with self._datos:
            self._peticiones += 1
            self._ultimas.append(linea)

    def hallazgo(self, h: Hallazgo) -> None:
        with self._datos:
            self._severidades[h.severidad] += 1
            if h.severidad != "info":  # son muchos y no corren prisa: están en el informe
                self._hallazgos.append({"severidad": h.severidad, "titulo": limpiar(h.titulo, 140), "donde": limpiar(h.url or h.activo, 160), "lugar": self._lugar(h)})

    def _lugar(self, h: Hallazgo) -> float:
        """En qué punto de la vuelta del halo se dibuja: dentro de la fase que lo encontró, siempre en el mismo sitio."""
        azar = int(h.id, 16)
        hechas = [i for i, f in enumerate(self._fases) if f["estado"] == "hecha"] or [0]
        fase = self._curso if self._curso is not None else hechas[azar % len(hechas)]
        return (fase + azar / 16 ** len(h.id)) / max(1, len(self._fases))

    def acabar(self) -> None:
        """Para el reloj."""
        self._final = time.monotonic()

    # ---- lo que se enseña --------------------------------------------------

    def ver(self, desde: int = 0) -> dict:
        """Todo lo de ahora mismo. De los hallazgos, solo los que siguen a los `desde` primeros."""
        e = self._estado
        resueltos = e.hecha("dns")
        cuentas = [(sum(bool(d["ips"] or not resueltos) for d in list(e.subdominios.values())), "nombre", "nombres"),
                   (sum(len(d["puertos"]) + len(d.get("udp", {})) for d in list(e.ips.values())), "puerto abierto", "puertos abiertos"), (len(e.webs), "sitio web", "sitios web")]
        with self._datos:
            return {
                "segundos": round(self._previos + (self._final or time.monotonic()) - self._inicio),
                "fases": [f | {"avance": self._avance if i == self._curso else None} for i, f in enumerate(self._fases)],
                "trafico": cuenta(self._peticiones, "petición", "peticiones") if self._peticiones else "",
                "encontrado": enumera([cuenta(*c) for c in cuentas if c[0]]),
                "severidades": {s: self._severidades[s] for s in SEVERIDADES},
                "hallazgos": self._hallazgos[max(0, desde):], "total": len(self._hallazgos),
                "notas": list(e.notas), "ultimas": list(self._ultimas), "hosts": self._hosts}


def _fichas(e: Estado) -> list[dict]:
    """Los hosts por los que empezar, con lo que se sabe de cada uno."""
    with suppress(RuntimeError):  # al parar puede quedar algún hilo apuntando: valen las fichas de antes
        return [_ficha(e, a) for a in ordenar(e)[:FICHAS] if a.puntos > 0]
    return []


def _ficha(e: Estado, a: Activo) -> dict:
    webs = [e.webs[s] for s in a.sitios]
    ip = a.host if es_ip(a.host) else next((w["ip"] for w in webs), "") or next(iter(e.subdominios.get(a.host, {}).get("ips", [])), "")
    tecnologias = dict.fromkeys(f"{t} {v}".strip() for w in webs for t, v in w["tecnologias"].items())
    puertos = [f"{p} {s.get('servicio', '')}".strip() for p, s in e.ips.get(ip, {}).get("puertos", {}).items()]
    return {"severidad": a.severidad, **{nombre: limpiar(texto, 300) for nombre, texto in (
        ("host", a.host), ("ip", "" if ip == a.host else ip), ("fallos", f"{fallos_de(a, 3)}." if a.fallos else ""), ("senales", frase(a.senales[:3])),
        ("tecnologias", ", ".join(list(tecnologias)[:6])), ("puertos", f"Puertos: {', '.join(puertos[:8])}" if puertos else ""))}}
