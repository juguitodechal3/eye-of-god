"""Qué saben ya del objetivo las fuentes públicas. No le envía nada."""

from __future__ import annotations

import json
from collections import Counter

from .. import externas
from ..alcance import es_interno
from ..analisis.parametros import es_estatica, forma
from ..fuentes import Descargador, Resultado, recolectar
from ..modelo import cuenta
from ..motor import Contexto
from .comun import anotar_nombre, sembrar

CON_URLS = ["urlscan", "wayback", "commoncrawl"]
MUESTRAS_POR_FORMA = 3


def ejecutar(ctx: Contexto) -> str:
    sembrar(ctx)
    raices = ctx.alcance.raices()
    sueltos = [h for h in ctx.alcance.hosts_fijos() if not any(h == r or h.endswith("." + r) for r in raices)]
    bajar = Descargador(cancelado=ctx.cancelado)
    fuera: set[str] = set()
    for dominio in (d for d in [*raices, *sueltos] if not es_interno(d)):
        resultados = recolectar(dominio, bajar, None if dominio in raices else CON_URLS,
                                lambda hechas, total: ctx.consola.avance(f"fuentes sobre {dominio}", hechas, total))
        if dominio in raices and ctx.opciones.externas and externas.instalada("subfinder"):
            ctx.consola.avance(f"subfinder sobre {dominio}")
            resultados["subfinder"] = _subfinder(ctx, dominio)
        for fuente, r in resultados.items():
            if r.error:
                ctx.nota(f"La fuente {fuente} no respondió para {dominio}: {r.error}.")
            for nombre in r.nombres:
                anotar_nombre(ctx, nombre, fuente)
                if not ctx.alcance.permite(nombre):
                    fuera.add(nombre)
            _guardar_urls(ctx, fuente, r.urls)
    if fuera:
        ctx.registro.info("nombres fuera del alcance, no se tocan: %s", ", ".join(sorted(fuera)))
    sin_tocar = f", {len(fuera)} fuera del alcance, sin tocar" if fuera else ""
    return f"{cuenta(len(ctx.estado.subdominios), 'nombre', 'nombres')}, {cuenta(len(ctx.estado.urls), 'URL histórica', 'URLs históricas')}{sin_tocar}"


def _guardar_urls(ctx: Contexto, fuente: str, urls: set[str]) -> None:
    """Guarda unas pocas URLs de cada forma: /item/1, /item/2… aportan lo mismo."""
    vistas: Counter[str] = Counter(forma(u) for u in ctx.estado.urls)
    for url in sorted(urls):
        clave = forma(url)
        if url in ctx.estado.urls:
            ctx.estado.urls[url] = sorted({*ctx.estado.urls[url], fuente})
        elif vistas[clave] < MUESTRAS_POR_FORMA and not es_estatica(url) and ctx.alcance.permite_url(url):
            vistas[clave] += 1
            ctx.estado.urls[url] = [fuente]


def _subfinder(ctx: Contexto, dominio: str) -> Resultado:
    orden = ["subfinder", "-d", dominio, "-oJ", "-silent", "-nc", "-duc", "-max-time", "5"]
    if ctx.profundo:
        orden.append("-all")
    salida = externas.ejecutar(orden, 400, ctx.cancelado)
    nombres = set()
    for linea in salida.texto.splitlines():
        try:
            nombres.add(json.loads(linea)["host"])
        except (ValueError, KeyError, TypeError):
            continue
    if not nombres and salida.codigo:
        return Resultado(error=salida.error.strip()[-120:] or f"código {salida.codigo}")
    return Resultado(nombres)
