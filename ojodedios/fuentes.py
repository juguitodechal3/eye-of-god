"""Fuentes públicas de subdominios y URLs. Consultarlas no toca al objetivo."""

from __future__ import annotations

import json
import re
import threading
import urllib.error
import urllib.request
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor, as_completed, wait
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .alcance import normalizar_host
from .red import AGENTE
from .ritmo import Cancelado

LIMITE_DESCARGA = 40_000_000
MAXIMO_URLS = 50_000
REINTENTABLES = {429, 500, 502, 503, 504}

Bajar = Callable[[str], str]


class ErrorFuente(Exception):
    """La fuente no contestó algo útil. No equivale a «cero resultados»."""


@dataclass
class Resultado:
    nombres: set[str] = field(default_factory=set)
    urls: set[str] = field(default_factory=set)
    error: str = ""


class Descargador:
    """Descarga con reintentos y TLS verificado. Nunca envía las cabeceras del programa.

    Al cancelar no espera a quien no contesta: esa descarga se abandona en su hilo."""

    def __init__(self, tiempo: float = 40, intentos: int = 3, cancelado: threading.Event | None = None):
        self.tiempo, self.intentos = tiempo, intentos
        self.cancelado = cancelado or threading.Event()

    def __call__(self, url: str, datos: bytes | None = None) -> str:
        cabeceras = {"User-Agent": AGENTE, "Accept": "*/*"}
        if datos is not None:
            cabeceras["Content-Type"] = "application/json"
        fallo = "sin respuesta"
        for intento in range(self.intentos):
            if self.cancelado.wait(3 * intento):
                raise Cancelado
            try:
                return self._bajar(urllib.request.Request(url, data=datos, headers=cabeceras))
            except urllib.error.HTTPError as e:
                with e:
                    if e.code == 404:
                        return e.read(100_000).decode("utf-8", "replace")
                fallo = f"HTTP {e.code}"
                if e.code not in REINTENTABLES:
                    break
            except (OSError, ValueError) as e:
                fallo = str(getattr(e, "reason", e)) or type(e).__name__
        raise ErrorFuente(fallo)

    def _bajar(self, peticion: urllib.request.Request) -> str:
        futuro: Future[str] = Future()

        def bajar() -> None:
            try:
                with urllib.request.urlopen(peticion, timeout=self.tiempo) as r:
                    futuro.set_result(r.read(LIMITE_DESCARGA).decode("utf-8", "replace"))
            except Exception as e:
                futuro.set_exception(e)
        threading.Thread(target=bajar, daemon=True).start()
        while not wait([futuro], 0.1).done:
            if self.cancelado.is_set():
                raise Cancelado
        return futuro.result()


# ---- analizadores ----------------------------------------------------------

def _de(dominio: str, candidatos) -> set[str]:
    """Deja solo nombres válidos del dominio; «*.x» cuenta como «x»."""
    nombres = set()
    for candidato in candidatos:
        nombre = normalizar_host(str(candidato).strip().removeprefix("*."))
        if nombre and (nombre == dominio or nombre.endswith("." + dominio)):
            nombres.add(nombre)
    return nombres


def _con_urls(dominio: str, urls) -> tuple[set[str], set[str]]:
    nombres, propias = set(), set()
    for url in urls:
        try:
            host = urlsplit(url).hostname or ""
        except ValueError:
            continue
        if encontrado := _de(dominio, [host]):
            nombres |= encontrado
            propias.add(url)
    return nombres, propias


def _crtsh(d: str, bajar: Bajar):
    datos = json.loads(bajar(f"https://crt.sh/?q=%25.{d}&output=json"))
    return _de(d, (n for c in datos for n in f"{c['name_value']}\n{c.get('common_name') or ''}".split("\n"))), set()


def _certspotter(d: str, bajar: Bajar):
    datos = json.loads(bajar(f"https://api.certspotter.com/v1/issuances?domain={d}&include_subdomains=true&expand=dns_names"))
    return _de(d, (n for c in datos for n in c["dns_names"])), set()


def _hackertarget(d: str, bajar: Bajar):
    texto = bajar(f"https://api.hackertarget.com/hostsearch/?q={d}")
    if "," not in texto:
        if "no records" in texto.lower():
            return set(), set()
        raise ErrorFuente(texto.strip()[:80] or "respuesta vacía")
    return _de(d, (linea.split(",")[0] for linea in texto.splitlines())), set()


def _rapiddns(d: str, bajar: Bajar):
    return _de(d, re.findall(r"<td>([^<>\s]+)</td>", bajar(f"https://rapiddns.io/subdomain/{d}?full=1"))), set()


def _urlscan(d: str, bajar: Bajar):
    datos = json.loads(bajar(f"https://urlscan.io/api/v1/search/?q=domain:{d}&size=100"))
    return _con_urls(d, (r[parte]["url"] for r in datos["results"] for parte in ("task", "page") if r.get(parte, {}).get("url")))


def _lista(plantilla: str):
    return lambda d, bajar: (_de(d, json.loads(bajar(plantilla.format(d)))), set())


def _wayback(d: str, bajar: Bajar):
    texto = bajar(f"https://web.archive.org/cdx/search/cdx?url=*.{d}/*&output=json&fl=original&collapse=urlkey&limit={MAXIMO_URLS}")
    return _con_urls(d, (fila[0] for fila in json.loads(texto or "[]")[1:]))


def _commoncrawl(d: str, bajar: Bajar):
    indice = json.loads(bajar("https://index.commoncrawl.org/collinfo.json"))[0]["cdx-api"]
    lineas = [json.loads(l) for l in bajar(f"{indice}?url=*.{d}&output=json&fl=url&limit={MAXIMO_URLS}").splitlines() if l.strip()]
    if any("url" not in l and "No Captures" not in str(l.get("message")) for l in lineas):
        raise ErrorFuente(str(lineas[0])[:80])
    return _con_urls(d, (l["url"] for l in lineas if "url" in l))


FUENTES: dict[str, Callable[[str, Bajar], tuple[set[str], set[str]]]] = {
    "crt.sh": _crtsh,
    "certspotter": _certspotter,
    "hackertarget": _hackertarget,
    "rapiddns": _rapiddns,
    "urlscan": _urlscan,
    "anubis": _lista("https://anubisdb.com/anubis/subdomains/{}"),
    "subdomain.center": _lista("https://api.subdomain.center/?domain={}"),
    "wayback": _wayback,
    "commoncrawl": _commoncrawl,
}


def recolectar(dominio: str, bajar: Bajar, fuentes=None, al_terminar=lambda *_: None) -> dict[str, Resultado]:
    """Consulta todas las fuentes a la vez; el fallo de una se anota y no afecta al resto."""
    def una(nombre: str) -> Resultado:
        try:
            nombres, urls = FUENTES[nombre](dominio, bajar)
            return Resultado(nombres, urls)
        except ErrorFuente as e:
            return Resultado(error=str(e))
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            return Resultado(error="respuesta inesperada (¿mantenimiento o cambio de formato?)")

    fuentes = list(fuentes or FUENTES)
    al_terminar(0, len(fuentes))
    with ThreadPoolExecutor(len(fuentes)) as ejecutor:
        futuros = {nombre: ejecutor.submit(una, nombre) for nombre in fuentes}
        for hechas, _ in enumerate(as_completed(futuros.values()), 1):
            al_terminar(hechas, len(fuentes))
    return {nombre: futuro.result() for nombre, futuro in futuros.items()}
