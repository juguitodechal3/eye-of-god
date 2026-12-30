"""Páginas que contestan «prohibido» y que se abren si se piden de otra forma.

Pasa cuando vigila un intermediario que mira la dirección letra por letra y la aplicación de detrás la entiende a su manera.
Aquí solo se piden páginas: ni se manda nada ni se prueban contraseñas.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Iterator
from dataclasses import dataclass
from urllib.parse import urlsplit

from ..analisis.comparar import Pagina
from ..analisis.html import leer_pagina
from ..analisis.parametros import es_peligrosa
from ..modelo import Hallazgo, cuenta, limpiar, orden_curl
from ..motor import Contexto
from ..red import Respuesta
from .comun import base_de, ruta_autorizada, webs_principales

CERRADA = (401, 403)
POR_SITIO = {"normal": 10, "profundo": 60}
DE_DENTRO = ("X-Forwarded-For", "X-Real-IP", "X-Client-IP", "X-Originating-IP", "X-Remote-IP", "X-Remote-Addr", "X-Cluster-Client-IP", "X-Custom-IP-Authorization", "True-Client-IP", "Client-IP")
CAMBIAN_LA_RUTA = ("X-Original-URL", "X-Rewrite-URL")
_VERSION = re.compile(r"/v(\d{1,2})(?=/)", re.I)
_JUGOSA = re.compile(r"(?i)admin|api|intern|panel|manag|dashboard|consol|actuator|debug|private|privad|staff|gestion|config|metric|status|swagger|graphql")
_SIGUE_CERRADA = re.compile(r"(?i)prohibid|denegad|no autorizad|sin permiso|forbidden|access denied|not (?:allowed|authori[sz]ed)|unauthori[sz]ed|log ?in required|inicia(?:r)? sesi[oó]n")
_APACHE = re.compile(r"/\.ht")  # Apache las cierra siempre, y bien


@dataclass(frozen=True)
class Truco:
    que: str  # cómo se cuenta
    ruta: str
    cabeceras: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class Abierta:
    truco: Truco
    era: int
    respuesta: Respuesta


def ejecutar(ctx: Contexto) -> str:
    abiertas: dict[tuple[str, str], dict[str, Abierta]] = {}
    miradas = [url for base in webs_principales(ctx) for url in _cerradas(ctx, base)]
    for url, abierta in ctx.paralelo(lambda u: _abrir(ctx, u), miradas, titulo="puertas cerradas"):
        if abierta:
            abiertas.setdefault((base_de(url), abierta.truco.que), {})[url] = abierta
    for (base, _), con_lo_mismo in abiertas.items():
        ctx.hallazgo(_hallazgo(base, con_lo_mismo))
    return f"{cuenta(len(miradas), 'página prohibida', 'páginas prohibidas')}, {cuenta(sum(map(len, abiertas.values())), 'se abre', 'se abren')} de otra forma"


def _cerradas(ctx: Contexto, base: str) -> list[str]:
    w = ctx.estado.webs[base]
    vistas = [w["inicio"]] if w["estado"] in CERRADA else []
    vistas += [*w.get("cerradas", []), *(r["url"] for r in ctx.estado.rutas if r["estado"] in CERRADA and base_de(r["url"]) == base)]
    por_ruta = {urlsplit(u).path or "/": u for u in vistas if not es_peligrosa(u) and not _APACHE.search(u)}
    todas = sorted(por_ruta.items(), key=lambda x: (x[0] != "/", not _JUGOSA.search(x[0]), x[0].count("/"), x[0]))
    tope = POR_SITIO.get(ctx.opciones.modo, 10)
    if len(todas) > tope:
        ctx.nota(f"{base}: {cuenta(len(todas) - tope, 'página prohibida', 'páginas prohibidas')} sin probar de otra forma, por el límite de {tope} por sitio{'' if ctx.profundo else '; usa --profundo para más'}.")
    return [f"{base}{ruta}" for ruta, _ in todas[:tope]]


# ---- de cuántas formas se puede pedir ---------------------------------------

def _trucos(ruta: str, raiz: str) -> Iterator[Truco]:
    carpeta, _, nombre = ruta.rstrip("/").rpartition("/")
    if nombre:
        entera, letra = f"{carpeta}/{nombre}", f"{ord(nombre[0]):02x}"
        otras = (entera if ruta.endswith("/") else f"{entera}/", f"{entera}/.", f"{carpeta}//{nombre}", f"{carpeta}/./{nombre}", f"{carpeta}/%2e/{nombre}", f"{carpeta}/;/{nombre}", f"{entera};/", f"{entera}..;/",
                 f"{entera}%20", f"{entera}%09", f"{entera}%2f", f"{carpeta}/%{letra}{nombre[1:]}", f"{carpeta}/%25{letra}{nombre[1:]}", f"{carpeta}/{nombre.swapcase()}")
        yield from (Truco(f"escribiendo la dirección como en {forma.replace(nombre, '…') if nombre in forma else 'una codificada'}", forma) for forma in otras if forma != ruta)
        yield from (Truco(f"con la cabecera {c}", raiz, ((c, ruta),)) for c in CAMBIAN_LA_RUTA)
    yield Truco("diciendo que se viene de dentro", ruta, tuple((c, "127.0.0.1") for c in DE_DENTRO))
    if m := _VERSION.search(ruta):
        yield from (Truco(f"en la versión {n} de la API", f"{ruta[:m.start()]}/v{n}{ruta[m.end():]}") for n in range(int(m[1]) - 1, 0, -1))


def _abrir(ctx: Contexto, url: str) -> Abierta | None:
    base, ruta = base_de(url), urlsplit(url).path
    raiz = f"{ruta_autorizada(ctx, base)}/"
    cerrada, portada = ctx.pedir(url), ctx.pedir(base + raiz)
    if cerrada is None or cerrada.estado not in CERRADA:
        return None
    inventada = f"{ruta.rstrip('/').rpartition('/')[0]}/ojo{secrets.token_hex(4)}"
    for truco, de_mentira in zip(_trucos(ruta, raiz), _trucos(inventada, raiz), strict=False):
        r = _pedir(ctx, base, truco)
        if r is None or not _ensena(r, cerrada, portada if ruta != raiz else None):
            continue
        if ruta != raiz and (otra := _pedir(ctx, base, de_mentira)) is not None and _iguales(otra, r, inventada, ruta, truco.ruta, de_mentira.ruta):
            continue  # contesta lo mismo a cualquier cosa
        truco = _solo_la_que_hace_falta(ctx, base, truco, r)
        otra_vez, sin_truco = _pedir(ctx, base, truco), ctx.pedir(url)
        if otra_vez is not None and sin_truco is not None and sin_truco.estado in CERRADA and _iguales(otra_vez, r, ruta, ruta):
            return Abierta(truco, cerrada.estado, r)
    return None


def _pedir(ctx: Contexto, base: str, truco: Truco) -> Respuesta | None:
    url = base + truco.ruta
    return ctx.pedir(url, cabeceras=dict(truco.cabeceras)) if ctx.alcance.permite_url(url) else None


def _ensena(r: Respuesta, cerrada: Respuesta, portada: Respuesta | None) -> bool:
    """¿Se ve algo que no sea la portada, otro «prohibido» o un formulario para entrar?"""
    if r.estado != 200 or not r.cuerpo.strip() or _SIGUE_CERRADA.search(r.texto):
        return False
    if r.es_html and any(f["clave"] for f in leer_pagina(r.texto, r.url).formularios):
        return False
    return Pagina.de(r).veces != Pagina.de(cerrada).veces and (portada is None or Pagina.de(r) != Pagina.de(portada))


def _iguales(una: Respuesta, otra: Respuesta, *rutas: str) -> bool:
    return Pagina.de(una, " ".join(rutas)) == Pagina.de(otra, " ".join(rutas))


def _solo_la_que_hace_falta(ctx: Contexto, base: str, truco: Truco, r: Respuesta) -> Truco:
    """Se mandan todas juntas para ahorrar; si algo se abre, se busca cuál ha sido."""
    if len(truco.cabeceras) > 1:
        for cabecera in truco.cabeceras:
            sola = Truco(f"{truco.que} ({cabecera[0]})", truco.ruta, (cabecera,))
            if (otra := _pedir(ctx, base, sola)) is not None and _iguales(otra, r):
                return sola
    return truco


def _hallazgo(base: str, abiertas: dict[str, Abierta]) -> Hallazgo:
    url, primera = min(abiertas.items())
    r, truco = primera.respuesta, primera.truco
    titulo = leer_pagina(r.texto, r.url).titulo if r.es_html else ""
    vieja = "versión" in truco.que
    demas = [urlsplit(u).path for u in sorted(abiertas) if u != url]
    return Hallazgo(
        "prohibido-saltado", "Una versión vieja de la API abre lo que la nueva prohíbe" if vieja else "Una página prohibida se abre si se pide de otra forma", "alta", "probable", base, url=url,
        descripcion="Contesta «prohibido» a quien la pide sin más, pero la enseña con un cambio en la petición. Mira qué hay dentro: de eso depende lo grave que es.",
        evidencia=limpiar(f"{urlsplit(url).path} contesta {primera.era}; {truco.que}, 200 y {cuenta(len(r.cuerpo), 'byte', 'bytes')}{f' («{titulo}»)' if titulo else ''}{f'. Con lo mismo se abren {', '.join(demas)}' if demas else ''}", 500),
        reproducir=f"{orden_curl(url)}; {orden_curl(base + truco.ruta, cabeceras=dict(truco.cabeceras))}", remedio="Comprueba el permiso en la propia aplicación, y no solo en el intermediario que tiene delante.",
        referencias=["https://portswigger.net/web-security/access-control"])
