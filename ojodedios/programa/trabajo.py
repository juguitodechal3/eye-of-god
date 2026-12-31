"""El escaneo que lleva la ventana, en su propio hilo, los que esperan detrás y los que ya se hicieron."""

from __future__ import annotations

import logging
import re
import threading
from collections.abc import Callable, Sequence
from pathlib import Path

from .. import escaneo, marcas
from ..alcance import Alcance, ErrorAlcance
from ..escaneo import ErrorUso, cargar
from ..informe.pagina import pagina
from ..informe.texto import SEVERIDAD, comparacion, fecha, nadie_contesta, presentacion, sin_fallos
from ..modelo import SEVERIDADES, Estado, cuenta, enumera
from ..motor import Contexto, Opciones, elegir
from ..sesion import Cuenta
from .pedido import Pedido
from .seguimiento import Seguimiento

_ID = re.compile(r"[a-z0-9-]{1,80}/\d{4}-\d\d-\d\d_\d{6}(-\d+)?")
ANTERIORES = 30
_registro = logging.getLogger("eyeofgod")


class Trabajo:
    """Un escaneo cada vez. Se le llama desde los hilos del servidor."""

    def __init__(self, raiz: Path):
        self.raiz = Path(raiz)
        self.al_terminar: Callable[[dict], object] = lambda _: None
        self.en_marcha = False
        self._cerrojo = threading.RLock()
        self._parada = threading.Event()
        self._hilo: threading.Thread | None = None
        self._ctx: Contexto | None = None
        self._seguimiento: Seguimiento | None = None
        self._que: dict = {}  # lo que no cambia mientras dura, y al final cómo acabó
        self._resumenes: dict[Path, tuple[tuple[int, int], dict]] = {}
        self._cola: list[tuple[int, Pedido]] = []  # cada uno con su número, para poder quitarlo
        self._ultimo_numero = 0
        self._cola_aviso = ""  # por qué no ha podido empezar el siguiente
        self._acabados: list[dict] = []  # los de antes en esta misma cola
        self._cuentas: dict[str, Sequence[Cuenta]] = {}  # las de cada escaneo, solo mientras el programa siga abierto

    # ---- órdenes -----------------------------------------------------------

    def escanear(self, pedido: Pedido) -> str:
        return self._lanzar(lambda: (pedido.alcance, *self._crear(pedido)), pedido.cuentas)

    def repetir(self, id_: str) -> str:
        """Uno nuevo con el alcance y las opciones de otro: así el informe puede decir qué ha cambiado."""
        def preparar():
            alcance, estado, _ = self._abrir(id_)
            opciones = Opciones(**estado.opciones)
            escaneo.comprobar(alcance, opciones)
            return alcance, *escaneo.crear(alcance, opciones, estado.programa, self.raiz)
        return self._lanzar(preparar, self._cuentas.get(id_, ()))

    def seguir(self, id_: str) -> str:
        return self._lanzar(lambda: self._abrir(id_), self._cuentas.get(id_, ()))

    def parar(self) -> None:
        """Guarda lo hecho y termina. No espera: el escaneo tarda un momento en soltar lo que tenga entre manos."""
        with self._cerrojo:  # o acaba antes de que empiece el siguiente de la cola, o lo para a él
            self._parada.set()
            if ctx := self._ctx:
                ctx.cancelado.set()

    def esperar(self, segundos: float) -> bool:
        if self._hilo:
            self._hilo.join(segundos)
        return not self.en_marcha

    # ---- la cola -----------------------------------------------------------

    def encolar(self, pedido: Pedido) -> str:
        """Lo empieza si no hay nada delante, y dice cuál es. Si lo hay, espera su turno."""
        with self._cerrojo:
            if not self.en_marcha and not self._cola:
                return self.escanear(pedido)
            self._ultimo_numero += 1
            self._cola.append((self._ultimo_numero, pedido))
            return ""

    def quitar(self, numero: int) -> None:
        with self._cerrojo:
            quedan = [(n, pedido) for n, pedido in self._cola if type(numero) is not int or n != numero]
            if len(quedan) == len(self._cola):
                raise ErrorUso("Ese ya no está en la cola.")
            self._cola = quedan

    def seguir_cola(self) -> str:
        with self._cerrojo:
            if not self._cola:
                raise ErrorUso("No hay nada esperando en la cola.")
            acabados = [*self._acabados, *([_como_fue(antes)] if (antes := self.avance()) else [])]
            id_ = self.escanear(self._cola[0][1])  # si no puede ni empezar, sigue siendo el primero
            self._cola.pop(0)
            self._cola_aviso, self._acabados = "", acabados
            return id_

    def guardar_cola(self) -> None:
        """Al cerrar, los que esperaban quedan como escaneos sin terminar: se siguen otro día. Sus cuentas no se guardan."""
        with self._cerrojo:
            for _, pedido in self._cola:
                try:
                    estado, carpeta = self._crear(pedido)
                    estado.guardar(carpeta / "estado.json")
                except OSError:
                    _registro.exception("no se pudo guardar la cola")
            self._cola = []

    @property
    def ocupado(self) -> bool:
        """Con uno en marcha, o con el siguiente a punto de empezar."""
        with self._cerrojo:
            return self.en_marcha or bool(self._cola) and not self._quieta()

    def _quieta(self) -> bool:
        """La cola espera a que se diga: se pulsó «Parar», o el siguiente no pudo empezar."""
        return bool(self._cola) and not self.en_marcha and (self._parada.is_set() or bool(self._cola_aviso))

    def _encadenar(self) -> None:
        with self._cerrojo:
            if self._cola and not self.en_marcha and not self._parada.is_set():
                try:
                    self.seguir_cola()
                except (ErrorUso, OSError) as e:
                    self._cola_aviso = f"El siguiente no ha podido empezar: {_motivo(e)}."

    # ---- lo que se ve ------------------------------------------------------

    def avance(self, desde: int = 0) -> dict | None:
        """El escaneo en marcha o, si no hay, el último que se hizo."""
        with self._cerrojo:
            que, seguimiento = self._que, self._seguimiento
            cola = [{"numero": n, "programa": p.programa, "que": f"Escaneo {p.opciones.modo} de {_objetivo(p.alcance)}"} for n, p in self._cola]
            que = que | {"cola": cola, "cola_quieta": self._quieta(), "cola_aviso": self._cola_aviso, "acabados": self._acabados}
        return que | seguimiento.ver(desde) if seguimiento else None

    def anteriores(self, maximo: int = ANTERIORES) -> list[dict]:
        lista: list[dict] = []
        carpetas = [c for c in self.raiz.glob("*/*") if _ID.fullmatch(_id(c)) and not (self.en_marcha and _id(c) == self._que["id"])]

        def orden(c: Path) -> tuple[str, int]:
            try:
                return c.name, (c / "estado.json").stat().st_mtime_ns
            except OSError:
                return c.name, 0

        for carpeta in sorted(carpetas, key=orden, reverse=True):
            if len(lista) == maximo:
                break
            try:
                lista.append(self._resumir(carpeta))
            except (ErrorUso, OSError):  # una carpeta a medio hacer o dañada no estorba a las demás
                continue
        return lista

    def _resumir(self, carpeta: Path) -> dict:
        version = (carpeta / "estado.json").stat().st_mtime_ns, marcas.version(carpeta)
        if self._resumenes.get(carpeta, (0,))[0] != version:
            alcance, estado, _ = self._abrir(_id(carpeta))
            estado, _ = marcas.sin_falsos(estado, marcas.leer(carpeta))
            self._resumenes[carpeta] = version, {
                "id": _id(carpeta), "programa": estado.programa, "objetivo": _objetivo(alcance), "cuando": fecha(estado.inicio), "terminado": bool(estado.fin),
                "severidades": {s: sum(h.severidad == s for h in estado.hallazgos.values()) for s in SEVERIDADES}}
        return self._resumenes[carpeta][1]

    def informe(self, id_: str) -> str:
        """La página del informe, hecha ahora: los escaneos viejos también estrenan sus mejoras."""
        carpeta, estado = cargar(self.carpeta(id_))
        return pagina(estado, carpeta, marcas.leer(carpeta))

    def carpeta(self, id_: str) -> Path:
        """La de un escaneo de aquí. Con cualquier otra cosa se niega."""
        if not isinstance(id_, str) or not _ID.fullmatch(id_) or id_ != self._que.get("id") and not (self.raiz / id_ / "estado.json").is_file():
            raise ErrorUso("Ese escaneo ya no está.")
        return self.raiz / id_

    # ---- por dentro --------------------------------------------------------

    def _crear(self, pedido: Pedido) -> tuple[Estado, Path]:
        return escaneo.crear(pedido.alcance, pedido.opciones, pedido.programa, self.raiz)

    def _abrir(self, id_: str) -> tuple[Alcance, Estado, Path]:
        carpeta, estado = cargar(self.carpeta(id_))
        try:
            return Alcance.leer(carpeta / "alcance.txt"), estado, carpeta
        except ErrorAlcance as e:
            raise ErrorUso(f"No se puede leer el alcance de ese escaneo: {e}") from None

    def _lanzar(self, preparar: Callable[[], tuple[Alcance, Estado, Path]], cuentas: Sequence[Cuenta]) -> str:
        with self._cerrojo:
            if self.en_marcha:
                raise ErrorUso("Ya hay un escaneo en marcha: páralo o espera a que termine.")
            alcance, estado, carpeta = preparar()
            opciones = Opciones(**estado.opciones)
            self._parada.clear()
            self._ctx = None
            self._seguimiento = Seguimiento(estado, elegir(escaneo.FASES, opciones))
            self._que = {"id": _id(carpeta), "programa": estado.programa, "que": _presentar(alcance, opciones), "animo": "trabajo", "resumen": "", "aviso": ""}
            self._cuentas[self._que["id"]] = cuentas
            self._acabados = []
            self.en_marcha = True
            self._hilo = threading.Thread(target=self._correr, args=(alcance, estado, carpeta, self._seguimiento, cuentas), name="escaneo")
            self._hilo.start()
            return self._que["id"]

    def _empezar(self, ctx: Contexto) -> None:
        self._ctx = ctx
        if self._parada.is_set():  # se pulsó «Parar» antes de que hubiera qué parar
            ctx.cancelado.set()

    def _correr(self, alcance: Alcance, estado: Estado, carpeta: Path, seguimiento: Seguimiento, cuentas: Sequence[Cuenta]) -> None:
        try:
            terminado = escaneo.recorrer(alcance, estado, carpeta, seguimiento, self._empezar, cuentas)
            final = {"animo": "parado" if not terminado else "nadie" if not estado.hallazgos and nadie_contesta(estado) else "fin",
                     "resumen": " ".join(x for x in (presentacion(estado), comparacion(estado)) if x),
                     "aviso": " ".join(x for x in ("" if terminado else _a_medias(seguimiento), "" if estado.hallazgos else sin_fallos(estado)) if x)}
        except Exception as e:
            if self._ctx:
                self._ctx.registro.exception("el escaneo se paró por un error")
                self._ctx.cerrar()
            final = {"animo": "error", "resumen": f"El escaneo se paró por un error: {_motivo(e)}.", "aviso": ""}
        seguimiento.acabar()
        with self._cerrojo:
            self._que = self._que | final
            self.en_marcha = False
        self.al_terminar(self.avance())
        self._encadenar()


def anuncio(final: dict) -> tuple[str, str]:
    """Título y texto del aviso del escritorio cuando acaba un escaneo."""
    como = {"nadie": "no contesta nadie", "error": "el escaneo se ha parado"}.get(final["animo"], "escaneo terminado")
    fallos = enumera([cuenta(n, *SEVERIDAD[s]) for s, n in final["severidades"].items() if n and s != "info"])
    texto = final["resumen"] if final["animo"] == "error" else f"{fallos}." if fallos else final["aviso"] or "Solo hay hallazgos informativos."
    return f"{final['programa']}: {como}", texto


def _como_fue(final: dict) -> dict:
    """Lo que se deja a la vista de uno que ya ha acabado cuando empieza el siguiente."""
    return {"id": final["id"], "programa": final["programa"], "resumen": " ".join(dict.fromkeys(x for x in (anuncio(final)[1], final["aviso"]) if x))}


def _a_medias(seguimiento: Seguimiento) -> str:
    fases = [f["estado"] for f in seguimiento.ver()["fases"]]
    return f"Se quedó a medias, en la fase {next((i for i, e in enumerate(fases, 1) if e in ('interrumpida', 'espera')), len(fases))} de {len(fases)}."


def _motivo(e: Exception) -> str:
    return ((e.strerror or str(e)) if isinstance(e, OSError) else str(e)).removesuffix(".") or type(e).__name__


def _id(carpeta: Path) -> str:
    return f"{carpeta.parent.name}/{carpeta.name}"


def _presentar(alcance: Alcance, opciones: Opciones) -> str:
    como = ". No le envía nada: solo pregunta a fuentes públicas." if opciones.modo == "pasivo" else f", a {opciones.ritmo:g} peticiones por segundo como mucho."
    return f"Escaneo {opciones.modo} de {_objetivo(alcance)}{como}"


def _objetivo(alcance: Alcance) -> str:
    reglas = [r.texto for r in alcance.incluye]
    return ", ".join(reglas[:3]) + (f" y {len(reglas) - 3} más" if len(reglas) > 3 else "")
