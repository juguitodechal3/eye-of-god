"""Sitios que una IP del alcance sirve con otro nombre y que el DNS no cuenta.

Muchos servidores solo enseñan su web a quien los llama por su nombre: por la IP dan
una redirección o la página de fábrica. Aquí se aceptan los nombres que la propia IP
anuncia o que el /etc/hosts de este equipo le da, y se buscan otros. Se conecta siempre
a esa misma IP, con sus mismos límites.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable
from urllib.parse import urlsplit

from ..alcance import dominio_registrable, es_ip, es_sufijo_publico, normalizar_host
from ..analisis.html import Pagina, leer_pagina
from ..analisis.web import huella_cuerpo, sin_nombre
from ..dns import ErrorDNS
from ..modelo import cuenta
from ..motor import Contexto
from ..red import ErrorPeticion, Respuesta
from .comun import TU_HOSTS, anotar_nombre, direccion_base
from .dns import no_existe, palabras, resolver_nuevos

MENCION = "enlace o correo"
MENCIONES = 10
MAXIMO_POR_IP = 25
LUGARES = {"normal": 3, "profundo": 20}
SEGUNDOS = {"normal": 300, "profundo": 3600}
MAXIMO_ESCONDIDOS = 40
LIMITE = 200_000
_CORREO = re.compile(r"(?<=[\w.+-])@((?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*[a-z0-9])", re.I)

Firma = tuple | None  # None es que no contesta, que también es una respuesta


# ---- nombres que la IP anuncia ---------------------------------------------

def mencionados(r: Respuesta, pagina: Pagina) -> set[str]:
    """Dominios de los enlaces y correos de una portada."""
    hosts = [urlsplit(u).hostname for u in [*pagina.enlaces, *pagina.scripts]]
    return set(list(dict.fromkeys(h.lower() for h in [*hosts, *_CORREO.findall(r.texto[:500_000])] if h and not es_ip(h)))[:MENCIONES])


def adoptar(ctx: Contexto, nombre: str, ip: str, fuente: str) -> bool:
    """Acepta que `ip` también es `nombre`, salvo que el alcance lo excluya o el DNS lo sitúe en otra parte."""
    nombre = normalizar_host(nombre) or ""
    if not nombre or es_ip(nombre) or es_sufijo_publico(nombre) or nombre.endswith(".localdomain") or ctx.alcance.ip_de(nombre) or ctx.alcance.veta(nombre):
        return False
    if fuente == MENCION and not no_existe(ctx, nombre.rsplit(".", 1)[-1]):
        return False  # puede ser un simple enlace roto; un «.htb» o un «.local», no
    if sum(v == ip for v in ctx.estado.virtuales.values()) >= MAXIMO_POR_IP:
        return False
    try:
        conocidas = ctx.resolutor.ips(nombre)
    except ErrorDNS:
        conocidas = []
    if conocidas and ip not in conocidas:
        if nombre in ctx.resolutor.hosts:
            ctx.nota(f"Tu /etc/hosts pone {nombre} en {conocidas[0]}, pero quien dice llamarse así es {ip}. Si esa línea es vieja, corrígela y repite el escaneo.")
        return False
    zona = dominio_registrable(nombre)
    ctx.estado.virtuales[nombre] = ip
    if no_existe(ctx, zona):  # entonces nada de lo que cuelgue de él puede estar en otra parte
        ctx.estado.virtuales |= {zona: ip, f"*.{zona}": ip}
    ctx.consola.aviso(f"{ip} también se llama {nombre}: se mira con ese nombre, sin salir de esa IP.")
    anotar_nombre(ctx, nombre, fuente if fuente == TU_HOSTS else f"{fuente} de {ip}")
    return True


def apuntados(ctx: Contexto) -> list[str]:
    """Nombres que el /etc/hosts de este equipo ya le da a una IP del alcance."""
    return [n for n, ips in ctx.resolutor.hosts.items() for ip in ips
            if ctx.alcance.permite(ip) and (adoptar(ctx, n, ip, TU_HOSTS) or anotar_nombre(ctx, n, TU_HOSTS))]


# ---- nombres que nadie anuncia ---------------------------------------------

def buscar(ctx: Contexto) -> int:
    """Prueba un diccionario de nombres en los dominios que solo viven en una IP. Devuelve cuántos sitios nuevos hay."""
    lugares = _lugares(ctx)
    tope = LUGARES.get(ctx.opciones.modo, 3)
    if len(lugares) > tope:
        ctx.nota(f"Solo se buscaron sitios escondidos en {tope} de {len(lugares)} sitios que no están en el DNS{'' if ctx.profundo else '; usa --profundo para más'}.")
    return sum(_buscar_en(ctx, *lugar) for lugar in lugares[:tope])


def _lugares(ctx: Contexto) -> list[tuple[str, str, int]]:
    """(dominio, esquema, puerto). Un puerto que solo redirige se deja si otro enseña algo."""
    zonas = [z[2:] for z in ctx.estado.virtuales if z.startswith("*.")]
    elegidos = []
    for zona in zonas:
        webs = [w for w in ctx.estado.webs.values() if w["host"] == zona or w["host"].endswith(f".{zona}")]
        utiles = [w for w in webs if not w["redirige"]] or webs
        elegidos += dict.fromkeys((zona, w["esquema"], w["puerto"]) for w in utiles)
    return elegidos


def _por_contenido(r: Respuesta, nombre: str) -> tuple:
    return r.estado, sin_nombre(r.destino, nombre), huella_cuerpo(r.texto, nombre)


def _por_titulo(r: Respuesta, nombre: str) -> tuple:
    return r.estado, sin_nombre(r.destino, nombre), leer_pagina(r.texto, r.url).titulo


def _buscar_en(ctx: Contexto, zona: str, esquema: str, puerto: int) -> int:
    def pedir(nombre: str) -> Respuesta | None:
        url = direccion_base(esquema, nombre, puerto) + ctx.alcance.ruta_inicial(nombre, puerto)
        try:
            return ctx.cliente.pedir(url, cabeceras={"Connection": "close"}, limite=LIMITE)  # cada nombre es otra conexión
        except ErrorPeticion as e:
            if getattr(e, "motivo", "") == "tiempo":
                raise
            return None

    def inventado(largo: int = 5) -> str:
        return f"{secrets.token_hex(largo)}.{zona}"

    def firma(nombre: str, como: Callable) -> Firma:
        r = pedir(nombre)
        return como(r, nombre) if r else None

    muestras = [inventado(n) for n in (3, 5, 9)]
    if any(ctx.alcance.veta(n) for n in muestras):
        return 0
    try:
        respuestas = [(n, pedir(n)) for n in muestras]
    except ErrorPeticion:
        ctx.nota(f"No se buscaron sitios escondidos en {zona}: tarda demasiado en contestar.")
        return 0
    como = next((c for c in (_por_contenido, _por_titulo) if len({c(r, n) if r else None for n, r in respuestas}) == 1), None)
    if como is None:
        ctx.nota(f"No se buscaron sitios escondidos en {zona}: contesta distinto cada vez y no se podrían reconocer.")
        return 0
    normal = firma(muestras[0], como)

    candidatos = [n for p in palabras(ctx) if (n := f"{p}.{zona}") not in ctx.estado.subdominios and ctx.alcance.permite(n, puerto)]
    caben = int(ctx.opciones.ritmo * SEGUNDOS.get(ctx.opciones.modo, 300))
    if len(candidatos) > caben:
        ctx.nota(f"En {zona} se probaron {caben} nombres de {len(candidatos)} para buscar sitios escondidos: a este ritmo no dio tiempo a más.")
    distintos = [n for n, f in ctx.paralelo(lambda n: _sin_prisa(firma, n, como), candidatos[:caben], titulo=f"sitios escondidos en {zona}") if f and f != normal]

    # Si a mitad del camino empezó a bloquear, lo «distinto» es el bloqueo: se compara con lo que contesta ahora.
    ahora = _sin_prisa(firma, inventado(), como)
    if ahora != normal and distintos:
        ctx.nota(f"{zona} cambió de respuesta durante la búsqueda de sitios escondidos, quizá por un cortafuegos: puede faltar alguno.")
    encontrados = [n for n in distintos[:MAXIMO_ESCONDIDOS] if (f := _sin_prisa(firma, n, como)) and f not in (normal, ahora) and f[0] not in (400, 421)]
    for nombre in encontrados:
        anotar_nombre(ctx, nombre, "nombre virtual")
    resolver_nuevos(ctx, encontrados)
    if encontrados:
        ctx.consola.aviso(f"{cuenta(len(encontrados), 'sitio escondido', 'sitios escondidos')} en {ctx.alcance.ip_de(zona)}: {', '.join(encontrados[:6])}")
    return len(encontrados)


def _sin_prisa(firma: Callable, nombre: str, como: Callable) -> Firma:
    try:
        return firma(nombre, como)
    except ErrorPeticion:
        return None
