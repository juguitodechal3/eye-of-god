"""Lo que se hace desde la ventana con un escaneo ya hecho: repasar sus fallos, compararlo, apuntar sus nombres y vigilarlo."""

from __future__ import annotations

import re
from pathlib import Path

from .. import comparacion, escaneo, hosts, informe, marcas, programas
from .. import vigilar as reloj
from ..alcance import Alcance, ErrorAlcance
from ..escaneo import ErrorUso, cargar
from ..informe.pagos import se_paga
from ..informe.reporte import reporte as escribir_reporte
from ..informe.texto import CONFIANZA, fecha, se_puede_cobrar
from ..modelo import Estado, Hallazgo, cuenta, escribir_privado, limpiar
from ..vigilar import CADA
from .trabajo import _id

CABEN = 400  # fallos en la lista
COSAS = 20  # sitios, puertos o nombres en cada lista de cambios
LARGO = 4000
_CARPETA = re.compile(r"(\d{4}-\d\d-\d\d)_(\d\d)(\d\d)(\d\d)(-\d+)?")
_FIRMA = re.compile(r" # eyeofgod [a-z0-9-]+$")


# ---- repasar ----------------------------------------------------------------

def fallos(carpeta: Path) -> dict:
    """Los de un escaneo, del más grave al menos, con lo que se apuntó de cada uno."""
    carpeta, estado = cargar(carpeta)
    puestas, todos = marcas.leer(carpeta), estado.ordenados()
    cobrar = se_puede_cobrar(estado)
    return {"fallos": [_fallo(h, puestas.get(h.id), cobrar) for h in todos[:CABEN]], "faltan": max(0, len(todos) - CABEN)}


def marcar(carpeta: Path, fallo: str, estado: str, nota: str) -> dict:
    carpeta, e = cargar(carpeta)
    h = _buscar(e, fallo)
    if not isinstance(nota, str) or not isinstance(estado, str) or estado not in ("", *marcas.ESTADOS):
        raise ErrorUso("Esa marca no se entiende.")
    marcas.poner(carpeta, h.id, estado, nota)
    puestas = marcas.leer(carpeta)
    informe.escribir(e, carpeta)
    return _fallo(h, puestas.get(h.id), se_puede_cobrar(e))


def reporte(carpeta: Path, fallo: str, ingles: bool = False) -> dict:
    """Listo para pegar en la página del programa de recompensas."""
    _, estado = cargar(carpeta)
    h = _buscar(estado, fallo)
    return {"texto": escribir_reporte(h, estado, ingles), "avisar": estado.webs.get(h.activo, {}).get("avisar")}


def _buscar(estado: Estado, fallo: str) -> Hallazgo:
    if not isinstance(fallo, str) or fallo not in estado.hallazgos:
        raise ErrorUso("Ese fallo no está en este escaneo.")
    return estado.hallazgos[fallo]


def _fallo(h: Hallazgo, marca: marcas.Marca | None = None, cobrar: bool = False) -> dict:
    marca, (paga, porque) = marca or marcas.Marca(), se_paga(h) if cobrar else ("", "")
    return {"id": h.id, "corto": h.corto, "severidad": h.severidad, "titulo": limpiar(h.titulo, 140), "donde": limpiar(h.url or h.activo, 200), "confianza": CONFIANZA[h.confianza],
            "nuevo": h.nuevo, "estado": marca.estado, "nota": marca.nota, "paga": paga, "porque": porque}


# ---- comparar ---------------------------------------------------------------

def comparar(carpeta: Path, otra: Path | None = None) -> dict:
    """Con el anterior que miró lo mismo, o con el que se diga. Manda la fecha: siempre es del más viejo al más nuevo."""
    carpeta, este = cargar(carpeta)
    otros = _hermanos(carpeta)
    if otra is None:
        previo = escaneo.anterior(este, carpeta)
        otra = next((c for c in otros if previo and cargar(c)[1].inicio == previo.inicio), None)
        if otra is None:
            return {"entre": "No hay ninguno más viejo que mirara lo mismo.", "con": "", "otros": _para_elegir(otros), "grupos": [], "listas": [], "siguen": ""}
    elif otra.resolve().parent != carpeta.parent:
        raise ErrorUso("Solo se pueden comparar escaneos del mismo programa.")
    antes, despues = (e for _, e in sorted([(carpeta, este), cargar(otra)], key=_cuando))
    c = comparacion.comparar(antes, despues)
    grupos = [{"titulo": titulo, "fallos": [_fallo(h) for h in suyos[:CABEN]]} for titulo, campo in comparacion.FALLOS if (suyos := getattr(c, campo))]
    listas = [{"titulo": titulo, "cosas": [limpiar(x, 160) for x in cosas[:COSAS]], "mas": max(0, len(cosas) - COSAS)} for titulo, campo in comparacion.COSAS if (cosas := getattr(c, campo))]
    siguen = f"{'Sigue' if len(c.siguen) == 1 else 'Siguen'} {cuenta(len(c.siguen), 'fallo', 'fallos')} de antes." if c.siguen else ""
    igual = "" if grupos or listas else "Lo demás está igual." if siguen else "Todo sigue igual."
    return {"entre": f"Del {fecha(antes.inicio)} al {fecha(despues.inicio)}", "con": _id(otra.resolve()), "otros": _para_elegir(otros), "grupos": grupos, "listas": listas, "siguen": " ".join(x for x in (siguen, igual) if x)}


def _cuando(escaneado: tuple[Path, Estado]) -> tuple[str, int]:
    """La fecha va por segundos: si dos son del mismo, decide el número del final de la carpeta."""
    carpeta, e = escaneado
    m = _CARPETA.fullmatch(carpeta.name)
    return e.inicio, int(m[5][1:]) if m and m[5] else 1


def _hermanos(carpeta: Path) -> list[Path]:
    """Los demás escaneos del mismo programa, del más nuevo al más viejo."""
    return sorted((c for c in carpeta.parent.iterdir() if c != carpeta and _CARPETA.fullmatch(c.name) and (c / "estado.json").is_file()), key=lambda c: c.name, reverse=True)


def _para_elegir(carpetas: list[Path]) -> list[dict]:
    """La fecha sale del nombre de la carpeta: abrir cada escaneo solo para eso tardaría."""
    return [{"id": _id(c), "cuando": fecha("{0}T{1}:{2}:{3}".format(*_CARPETA.fullmatch(c.name).groups()))} for c in carpetas]


# ---- nombres ----------------------------------------------------------------

def nombres(carpeta: Path) -> dict:
    """Los que solo conoce este escaneo, y si el equipo ya sabe adónde llevan."""
    _, estado, plan, texto = _plan(carpeta)
    return {"fichero": str(hosts.HOSTS), "faltan": [_sin_firma(x) for x in plan.lineas], "nombres": sorted((n for x in plan.lineas for n in _sin_firma(x).split()[1:]), key=lambda n: (n.count("."), n)),
            "puestas": [_sin_firma(x) for x in hosts.nuestras(texto, estado.programa)], "estan": plan.estan, "chocan": [{"nombre": limpiar(n, 120), "ip": limpiar(ip, 60)} for n, ip in plan.chocan],
            "ordenes": hosts.a_mano(plan, texto)}


def apuntar(carpeta: Path) -> dict:
    """La contraseña la pide el sistema en su propia ventana: aquí no llega."""
    if error := hosts.poner(_plan(carpeta)[2], con=("pkexec",)):
        raise ErrorUso(error)
    return nombres(carpeta)


def borrar_nombres(carpeta: Path) -> dict:
    _, estado, _, texto = _plan(carpeta)
    if error := hosts.quitar(hosts.nuestras(texto, estado.programa), con=("pkexec",)):
        raise ErrorUso(error)
    return nombres(carpeta)


def _plan(carpeta: Path) -> tuple[Path, Estado, hosts.Propuesta, str]:
    carpeta, estado = cargar(carpeta)
    texto = hosts.leer()
    return carpeta, estado, hosts.propuesta(estado, _alcance(carpeta), texto), texto


def _sin_firma(linea: str) -> str:
    return _FIRMA.sub("", linea)


# ---- vigilar ----------------------------------------------------------------

def vigilado(carpeta: Path) -> dict:
    """Si se repite solo, cada cuánto, y si no se puede, por qué."""
    carpeta, _ = cargar(carpeta)
    ahora = next(({"cada": v.cada, "cuando": v.cuando, "proximo": v.proximo, "fallo": v.fallo} for v in reloj.vigilados() if v.alcance == _copia(carpeta)), None)
    impide = "" if _alcance(carpeta).autorizacion else "Para vigilar hay que enviarle tráfico, y este escaneo no dice de dónde sale tu permiso. Haz antes uno normal."
    return {"cada": {clave: textos[3] for clave, textos in CADA.items()}, "ahora": ahora, "impide": impide}


def vigilar(carpeta: Path, cada: str, resultados: Path) -> dict:
    """Lo enciende o, sin decir cada cuánto, lo apaga. Trabaja con una copia del alcance que no depende de este escaneo."""
    carpeta, estado = cargar(carpeta)
    copia = _copia(carpeta)
    if cada == "":
        reloj.apagar(copia)
        copia.unlink(missing_ok=True)
        return vigilado(carpeta)
    if not isinstance(cada, str) or cada not in CADA:
        raise ErrorUso("Elige cada cuánto.")
    if impide := vigilado(carpeta)["impide"]:
        raise ErrorUso(impide)
    alcance = _alcance(carpeta)
    faltan = ["" if alcance.programa else f"@programa: {limpiar(estado.programa, 200)}", "" if alcance.ritmo or not (ritmo := estado.opciones.get("ritmo")) else f"@ritmo: {ritmo:g}"]
    escribir_privado(copia, "".join(f"{linea}\n" for linea in faltan if linea) + alcance.texto)
    reloj.encender(copia, cada, resultados.resolve())
    return vigilado(carpeta)


def _copia(carpeta: Path) -> Path:
    return carpeta.parent / "vigilar.txt"


def _alcance(carpeta: Path) -> Alcance:
    try:
        return Alcance.leer(carpeta / "alcance.txt")
    except ErrorAlcance as e:
        raise ErrorUso(f"No se puede leer el alcance de ese escaneo: {e}") from None


# ---- traer un programa ------------------------------------------------------

def traer(direccion: str) -> dict:
    """Lo que publica un programa de recompensas, como se escribiría en la ventana."""
    if not isinstance(direccion, str) or len(direccion) > LARGO:
        raise ErrorUso(programas.PEDIDO)
    p = programas.traer(direccion)
    if not p.abierto:
        raise ErrorUso(f"{p.nombre} aparece cerrado: sin su permiso no se puede escanear")
    alcance = Alcance.de_texto(p.texto)
    return {"nombre": p.nombre, "objetivo": " ".join(r.texto for r in alcance.incluye), "evitar": " ".join(r.texto for r in alcance.excluye), "ritmo": f"{alcance.ritmo:g}" if alcance.ritmo else "",
            "avisos": p.avisos, "por_leer": p.por_leer, "resumen": f"{p.nombre}: {p.dentro} dentro y {p.fuera} fuera."}
