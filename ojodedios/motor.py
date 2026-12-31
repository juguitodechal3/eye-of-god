"""Ejecuta las fases en orden, guarda el avance y anota lo que no se pudo comprobar."""

from __future__ import annotations

import contextvars
import logging
import queue
import threading
import time
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from . import externas
from .alcance import Alcance, es_privada
from .consola import Consola
from .dns import Resolutor
from .modelo import Estado, Hallazgo, limpiar
from .navegador import Navegador, SinNavegador
from .red import AGENTE, Cliente, ErrorRed, FueraDeAlcance, Respuesta
from .ritmo import Cancelado
from .oyente import Oyente
from .sesion import Cuenta


@dataclass
class Opciones:
    modo: str = "normal"  # pasivo, normal o profundo
    ritmo: float = 10
    hilos: int = 20
    proxy: str = ""
    resolvers: list[str] = field(default_factory=list)
    solo: list[str] = field(default_factory=list)
    sin: list[str] = field(default_factory=list)
    externas: bool = True
    diccionario: str = ""  # lista de rutas para ffuf
    oast: bool = True
    formularios: bool = False  # rellenarlos y enviarlos: deja cosas escritas en el sitio
    tocar: bool = False  # pruebas que cambian cosas, solo en redes privadas
    cuentas: int = 0  # cuántas se han dado para entrar; ellas no se guardan
    escucha: str = ""  # dirección de este equipo a la que puede llamar el objetivo, con puerto o sin él; en redes privadas se sabe sola
    puertos: str = ""  # «todos» son los 65 535; si no, los habituales, y en profundo si son pocos equipos
    semillas: list[str] = field(default_factory=list)  # rutas o URLs importadas de un esquema OpenAPI/Postman


@dataclass(frozen=True)
class Fase:
    clave: str
    titulo: str
    ejecutar: Callable[["Contexto"], str]
    activa: bool = True  # ¿envía algo al objetivo?
    necesita: tuple[str, ...] = ()  # fases sin cuyos datos no puede hacer nada


class Omitida(Exception):
    """La fase no puede hacer su trabajo aquí. No es un error, pero tampoco está hecha."""


class FaseNecesaria(ValueError):
    """Se ha pedido quitar una fase de la que depende otra."""


class Contexto:
    def __init__(self, alcance: Alcance, opciones: Opciones, estado: Estado, carpeta: Path, consola: Consola, cuentas: Sequence[Cuenta] = ()):
        self.alcance, self.opciones, self.estado, self.consola = alcance, opciones, estado, consola
        alcance.virtuales = estado.virtuales  # el mismo diccionario: lo que se añada vale enseguida y se guarda
        self.carpeta = Path(carpeta)
        self.cancelado = threading.Event()
        self.fallos: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self.errores_internos = 0
        self.fase = ""  # la que está en marcha
        self.cuentas = list(cuentas)
        self._navegador: Navegador | None = None
        self._sin_navegador, self._al_abrir = False, threading.Lock()
        self.oyentes: dict[str, Oyente] = {}  # los que esperan llamadas, por la dirección de este equipo donde están
        self.al_acabar: list[Callable[[], None]] = []  # lo que una fase deja para cuando hayan terminado las demás
        self.sondeados: set[tuple[str, int]] = set()  # (host, puerto) web ya visitados
        self._cerrojo = threading.Lock()
        self._peticiones_previas = estado.peticiones

        self.registro = logging.getLogger(f"ojo.{id(self)}")
        self.registro.propagate = False
        self._manejador = logging.FileHandler(self.carpeta / "registro.log", encoding="utf-8")
        self._manejador.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        self.registro.handlers[:] = [self._manejador]  # sin los de un escaneo anterior que tuviera este mismo id
        self.registro.setLevel(logging.INFO)
        self._bitacora = self.carpeta / "peticiones.log"
        self._bitacora.touch()
        self._bitacora_f = None
        self._cerrado = False

        self.resolutor = Resolutor(opciones.resolvers or None, ritmo=max(200, opciones.ritmo * 20), cancelado=self.cancelado, situar=alcance.ip_de)
        self.cliente = Cliente(
            alcance, self.resolutor, ritmo_host=opciones.ritmo, ritmo_total=max(60, opciones.ritmo * 6),
            cabeceras={"User-Agent": alcance.agente or AGENTE, **alcance.cabeceras},
            proxy=opciones.proxy, cancelado=self.cancelado, registrar=self._anotar_peticion)

    def se_toca(self, ip: str) -> bool:
        """¿Se puede cambiar algo en ese equipo? Hace falta haberlo pedido y que no esté en internet."""
        return self.opciones.tocar and self.opciones.modo != "pasivo" and es_privada(ip)

    @property
    def navegador(self) -> Navegador | None:
        """El que no se ve. Se abre la primera vez que hace falta; nada si aquí no se puede o no se quiere."""
        with self._al_abrir:
            if self._navegador is None and "navegador" not in self.opciones.sin and not self._sin_navegador:
                try:
                    self._navegador = Navegador(self.cliente).__enter__()
                except SinNavegador as e:
                    self._sin_navegador = True
                    self.registro.info("sin navegador: %s", e)
            return self._navegador

    def cerrar(self) -> None:
        """Al interrumpir puede quedar alguna petición en vuelo. Los dos registros se reabren solos para apuntar cómo acaba."""
        if self._navegador:
            self._navegador.cerrar()
        for oyente in self.oyentes.values():
            oyente.cerrar()
        self.cliente.cerrar()
        with self._cerrojo:
            self._cerrado = True
            if self._bitacora_f is not None:
                self._bitacora_f.flush()
                self._bitacora_f.close()
                self._bitacora_f = None
        self._manejador.close()

    def acabar(self) -> None:
        while self.al_acabar:
            self.al_acabar.pop(0)()

    @property
    def profundo(self) -> bool:
        return self.opciones.modo == "profundo"

    # ---- registro ----------------------------------------------------------

    def _anotar_peticion(self, metodo: str, url: str, resultado) -> None:
        linea = f"{datetime.now().isoformat(timespec='milliseconds')}\t{metodo}\t{limpiar(url, 2000)}\t{resultado}\n"
        with self._cerrojo:
            if self._cerrado:
                with self._bitacora.open("a", encoding="utf-8", errors="replace") as bitacora:
                    bitacora.write(linea)
            else:
                if self._bitacora_f is None:
                    self._bitacora_f = self._bitacora.open("a", buffering=1, encoding="utf-8", errors="replace")
                self._bitacora_f.write(linea)
        self.consola.peticion(metodo, url, resultado)

    def nota(self, texto: str) -> None:
        """Algo que el informe debe confesar: una fuente caída, un límite, una fase a medias."""
        with self._cerrojo:
            if texto in self.estado.notas:
                return
            self.estado.notas.append(texto)
        self.consola.aviso(texto)

    def hallazgo(self, h: Hallazgo) -> None:
        h.fase = h.fase or self.fase
        if sesion := self.cliente.sesion:
            h.reproducir = sesion.para_repetir(h.reproducir, h.url)
            h.descripcion = f"{h.descripcion} Solo se ve después de entrar con una cuenta.".strip()
        with self._cerrojo:
            nuevo = self.estado.agregar(h)
        if nuevo:
            self.consola.hallazgo(h)

    # ---- trabajo -----------------------------------------------------------

    def pedir(self, url: str, **opciones) -> Respuesta | None:
        """Como cliente.pedir, pero un fallo de red se cuenta y devuelve None."""
        try:
            return self.cliente.pedir(url, **opciones)
        except FueraDeAlcance:
            motivo = "fuera de alcance"
        except ErrorRed as e:
            motivo = e.motivo
        with self._cerrojo:
            self.fallos[urlsplit(url).hostname or ""][motivo] += 1
        return None

    def externa(self, orden: list[str], tiempo: float, *oyentes, cabe: int = externas.CABE, entorno: dict[str, str] | None = None) -> externas.Salida:
        """Lanza un programa que habla con el objetivo. Se anota porque sus peticiones no se pueden contar."""
        with self._cerrojo:
            if orden[0] not in self.estado.externas:
                self.estado.externas.append(orden[0])
        return externas.ejecutar(orden, tiempo, self.cancelado, *oyentes, cabe=cabe, entorno=entorno)

    def paralelo(self, funcion: Callable, elementos: Iterable, hilos: int | None = None, titulo: str = "", pasos: int = 0) -> Iterator[tuple]:
        """Va dando (elemento, resultado) según terminan. Los errores inesperados se registran.

        `pasos` son las peticiones que lleva cada uno, más o menos: con ellas el avance se ve también mientras dura.
        """
        elementos = list(elementos)
        cola: queue.SimpleQueue = queue.SimpleQueue()
        previas, total = self.cliente.peticiones, len(elementos) * (pasos or 1)

        def avanzar(hechos: int) -> None:
            if titulo:
                self.consola.avance(titulo, min(total, max(hechos * pasos, self.cliente.peticiones - previas)) if pasos else hechos, total)

        def trabajo(elemento):
            try:
                cola.put((elemento, funcion(elemento), True))
            except Cancelado:
                cola.put((elemento, None, False))
            except Exception:
                self.registro.exception("error interno al procesar %s", limpiar(repr(elemento), 500))
                with self._cerrojo:
                    self.errores_internos += 1
                cola.put((elemento, None, False))

        if elementos:
            avanzar(0)
        ejecutor = ThreadPoolExecutor(max(1, min(hilos or self.opciones.hilos, len(elementos))))
        try:
            for elemento in elementos:
                ejecutor.submit(contextvars.copy_context().run, trabajo, elemento)
            for hechos in range(1, len(elementos) + 1):
                while True:
                    if self.cancelado.is_set():
                        raise Cancelado
                    try:
                        elemento, resultado, bien = cola.get(timeout=0.2)
                        break
                    except queue.Empty:
                        if pasos:
                            avanzar(hechos - 1)
                avanzar(hechos)
                if bien:
                    yield elemento, resultado
        finally:
            ejecutor.shutdown(wait=False, cancel_futures=True)

    def guardar(self) -> None:
        with self._cerrojo:  # al interrumpir puede quedar algún hilo que todavía encuentre algo
            self.estado.peticiones = self._peticiones_previas + self.cliente.peticiones
            self.estado.guardar(self.carpeta / "estado.json")


def elegir(fases: list[Fase], opciones: Opciones) -> list[Fase]:
    """Las fases que tocan, incluidas las que dan sus datos a las pedidas."""
    necesita = {f.clave: f.necesita for f in fases}
    pedidas = set(opciones.solo or necesita)
    por_mirar = list(pedidas)
    while por_mirar:
        nuevas = set(necesita[por_mirar.pop()]) - pedidas
        pedidas |= nuevas
        por_mirar += nuevas
    elegidas = [f for f in fases if f.clave in pedidas - set(opciones.sin) and not (f.activa and opciones.modo == "pasivo")]
    for f in elegidas:
        if faltan := set(f.necesita) & set(opciones.sin):
            raise FaseNecesaria(f"«{f.clave}» necesita los datos de «{min(faltan)}»: quita las dos o ninguna")
    return elegidas


def ejecutar_fases(ctx: Contexto, fases: list[Fase]) -> None:
    elegidas = elegir(fases, ctx.opciones)
    for numero, fase in enumerate(elegidas, 1):
        if ctx.estado.hecha(fase.clave):
            continue
        if ctx.cancelado.is_set():
            raise Cancelado
        ctx.fase = fase.clave
        ctx.consola.fase(numero, len(elegidas), fase.titulo)
        caducadas = ctx.estado.fases.get(fase.clave, {}).get("notas", [])  # las de un intento anterior
        ctx.estado.notas = [n for n in ctx.estado.notas if n not in caducadas]
        inicio, errores, previas = time.monotonic(), ctx.errores_internos, len(ctx.estado.notas)
        datos = {"titulo": fase.titulo, "estado": "hecha", "resumen": ""}
        interrumpida = False
        try:
            datos["resumen"] = fase.ejecutar(ctx)
        except (KeyboardInterrupt, Cancelado):
            ctx.cancelado.set()
            interrumpida = True
            datos.update(estado="interrumpida", resumen="interrumpida antes de terminar")
        except Omitida as e:
            datos.update(estado="omitida", resumen=str(e))
        except Exception as e:
            ctx.registro.exception("la fase %s falló", fase.clave)
            datos.update(estado="error", resumen=f"falló: {limpiar(str(e), 120)}")
            ctx.nota(f"La fase «{fase.titulo}» no terminó: {limpiar(str(e), 120)}. Detalle en registro.log.")
        if ctx.errores_internos > errores:
            ctx.nota(f"«{fase.titulo}»: {ctx.errores_internos - errores} comprobaciones fallaron por un error interno. Detalle en registro.log.")
        datos["segundos"] = round(time.monotonic() - inicio, 1)
        datos["notas"] = ctx.estado.notas[previas:]
        ctx.estado.fases[fase.clave] = datos
        ctx.guardar()
        ctx.consola.fin_fase(datos["resumen"], datos["segundos"], datos["estado"])
        if interrumpida:
            ctx.acabar()  # sin esperar a nada: solo se recoge lo que ya haya
            raise Cancelado
    ctx.acabar()
