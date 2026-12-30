"""Enviar formularios sin pasarse: con tope, renovando las fichas ocultas y apuntando lo que se deja escrito en el sitio."""

from __future__ import annotations

import secrets
import threading
from collections.abc import Iterable
from urllib.parse import quote, urldefrag, urljoin

from ..analisis.galletas import leer
from ..analisis.html import leer_pagina
from ..analisis.puntos import DE_FORMULARIO, Punto, de_formulario, se_puede_enviar
from ..modelo import Hallazgo, cuenta, limpiar, orden_curl
from ..motor import Contexto
from ..red import Respuesta
from .comun import base_de

TOPE = {"normal": 40, "profundo": 400}  # por formulario, entre todas las fases
VISITAS = 15  # páginas donde se busca lo que se dejó
TEXTOS = 40
_A_LA_VEZ = 4
_cerrojo = threading.Lock()


def puntos(ctx: Contexto, formularios: list[dict] | None = None) -> list[Punto]:
    """Los formularios que se van a enviar, si se ha pedido."""
    envian = [f for f in (ctx.estado.formularios if formularios is None else formularios) if f["metodo"] != "GET"]
    buenos = [f for f in envian if se_puede_enviar(f) and ctx.alcance.permite_url(f["accion"])]
    if not ctx.opciones.formularios:
        if envian:
            ctx.nota(f"No se probó el envío de {cuenta(len(envian), 'formulario', 'formularios')}, para no modificar nada: hay que revisarlo a mano"
                     + (f". Con --formularios se {'prueba' if len(buenos) == 1 else 'prueban'} {len(buenos)}." if buenos else "."))
        return []
    con_fichero = sum(f["fichero"] and not f["clave"] for f in envian) if ctx.opciones.tocar else 0  # esos los prueba otra fase
    if serios := len(envian) - len(buenos) - con_fichero:
        ctx.nota(f"No se probó el envío de {cuenta(serios, 'formulario', 'formularios')} con clave, ficheros o que pagan, borran o cambian algo: hay que revisarlo a mano.")
    return list({(p.url, tuple(n for n, _ in p.parametros)): p for f in buenos if (p := de_formulario(f))}.values())


def enviar(ctx: Contexto, punto: Punto, cabeceras: dict[str, str] | None = None, **opciones) -> Respuesta | None:
    dejado = contar(ctx, punto)
    if dejado is None:
        return None
    propias = {**DE_FORMULARIO, **(cabeceras or {})}
    if punto.ocultos and punto.pagina:
        punto, galletas = _renovar(ctx, punto)
        previas = propias.get("Cookie") or ctx.cliente.cabeceras.get("Cookie")
        if unidas := "; ".join(filter(None, (previas, *galletas))):
            propias["Cookie"] = unidas
    with _cerrojo:
        for _, valor in punto.parametros:
            if "ojo" in valor and len(dejado["textos"]) < TEXTOS and (corto := limpiar(valor, 120)) not in dejado["textos"]:
                dejado["textos"].append(corto)
    return ctx.pedir(punto.url, metodo="POST", cabeceras=propias, cuerpo=(punto.cuerpo or "").encode(), **opciones)


def contar(ctx: Contexto, punto: Punto) -> dict | None:
    """Cuenta el envío. Nada si ya no se puede mandar más a ese formulario."""
    tope = TOPE.get(ctx.opciones.modo, 40)
    clave = {"pagina": punto.pagina or punto.url, "accion": punto.url}
    with _cerrojo:
        dejado = next((d for d in ctx.estado.dejado if clave.items() <= d.items()), None)
        if dejado is None:
            ctx.estado.dejado.append(dejado := {**clave, "envios": 0, "textos": []})
        if dejado["envios"] < tope:
            dejado["envios"] += 1
            return dejado
    ctx.nota(f"Se dejó de probar el formulario de {punto.pagina or punto.url} al llegar a {tope} envíos.")
    return None


def _renovar(ctx: Contexto, punto: Punto) -> tuple[Punto, list[str]]:
    """Las fichas de un formulario caducan o valen una sola vez: se coge su página otra vez, con sus cookies."""
    r = ctx.pedir(punto.pagina, seguir=True)
    if r is None or not r.es_html:
        return punto, []
    nombres = {n for n, _ in punto.parametros}
    igual = next((f for f in leer_pagina(r.texto, r.url).formularios if f["metodo"] == "POST" and nombres <= {c["nombre"] for c in f["campos"]}), None)
    for campo in igual["campos"] if igual else ():
        # Si el valor ya no es el de fábrica, es que se está probando algo en él.
        if campo["nombre"] in punto.ocultos and dict(punto.parametros).get(campo["nombre"]) == dict(punto.ocultos_de_fabrica)[campo["nombre"]]:
            punto = punto.con(campo["nombre"], quote(campo["valor"], safe=""))
    return punto, [f"{g.nombre}={g.valor}" for g in leer(r.todas("set-cookie")) if not g.borra]


# ---- lo que se queda guardado ----------------------------------------------

def guardados(ctx: Contexto, los: Iterable[Punto]) -> list[Hallazgo]:
    """Deja una marca en cada campo y mira en qué páginas sale tal cual. La etiqueta no existe: ningún navegador hace nada con ella."""
    hallazgos: dict[tuple[str, str], Hallazgo] = {}
    for punto, propios in ctx.paralelo(lambda p: _guardado(ctx, p), los, _A_LA_VEZ, "lo que se queda guardado"):
        hallazgos |= {(h.url, h.parametro): h for h in propios or ()}
    return list(hallazgos.values())


def _guardado(ctx: Contexto, punto: Punto) -> list[Hallazgo]:
    primera = _dejar_y_buscar(ctx, punto, None)
    if not primera:
        return []
    segunda = _dejar_y_buscar(ctx, punto, {url for url, _ in primera})
    return [_hallazgo(punto, url, nombre, segunda[url, nombre]) for url, nombre in primera if (url, nombre) in segunda]


def _dejar_y_buscar(ctx: Contexto, punto: Punto, donde: set[str] | None) -> dict[tuple[str, str], Punto]:
    raiz, marcado, marcas = secrets.token_hex(3), punto, {}
    for i, nombre in enumerate(punto.de_texto):
        marcas[nombre] = f"<ojo{raiz}{i:02d}>"
        marcado = marcado.con(nombre, quote(f"ojo{marcas[nombre]}", safe=""))
    r = marcado.pedir(ctx) if marcas else None
    if r is None:
        return {}
    if donde is None:
        destino = [urldefrag(urljoin(r.url, r.destino)).url] if r.destino else []
        base = base_de(punto.url)
        donde = {u: None for u in (punto.pagina, *destino, *sorted((u for u in ctx.estado.urls if base_de(u) == base), key=len)) if u and base_de(u) == base}
        donde = list(donde)[:VISITAS]
    vistas = {}
    for url in donde:
        pagina = ctx.pedir(url)
        if pagina is not None and pagina.es_html:
            vistas |= {(url, nombre): marcado for nombre, marca in marcas.items() if marca in pagina.texto}
    return vistas


def _hallazgo(punto: Punto, url: str, nombre: str, prueba: Punto) -> Hallazgo:
    return Hallazgo(
        "xss-almacenado", "XSS que se queda guardado", "alta", "probable", base_de(url), url=url, parametro=nombre, reproducir=f"{prueba.curl()}; {orden_curl(url)}",
        descripcion="Lo que alguien escribe en el formulario se guarda, y el navegador de quien abra después la página lo tomaría por código. Falta confirmarlo en un navegador.",
        evidencia=f"una etiqueta inventada, enviada desde {limpiar(punto.pagina or punto.url, 200)}, sale sin escapar en la página. Repetido dos veces con marcas distintas",
        remedio="Escapa la salida según el contexto, también lo que sale de tu base de datos.", referencias=["https://portswigger.net/web-security/cross-site-scripting/stored"])
