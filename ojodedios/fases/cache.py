"""Cachés que guardan para todos lo que manda uno, o que enseñan a cualquiera la página de una cuenta.

Lo que se guarda en una caché les sale a los demás. Por eso cada prueba va a una dirección con un parámetro inventado, que solo
conoce este programa, y si la caché no hace caso de los parámetros no se prueba nada.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Iterable, Iterator
from urllib.parse import quote, urlsplit

from ..analisis.comparar import ensena, lo_dicho
from ..analisis.parametros import es_estatica, es_peligrosa, forma
from ..modelo import Hallazgo, orden_curl
from ..motor import Contexto
from ..red import Respuesta
from ..sesion import Sesion
from .comun import base_de

PAGINAS = {"normal": 10, "profundo": 40}
DE_CUENTA = {"normal": 4, "profundo": 15}
# Primero la más usada y sola: hay cortafuegos que cierran la puerta si ven varias juntas.
CABECERAS = (("X-Forwarded-Host",), ("X-Host", "X-Forwarded-Server", "X-HTTP-Host-Override", "Forwarded"))
# Los que ponen los anuncios. Muchas cachés no los miran, para no guardar mil veces la misma página.
DE_ANUNCIOS = ("utm_source", "utm_medium", "utm_campaign", "utm_content", "utm_term", "gclid", "fbclid", "mc_cid", "_ga")
DISFRACES = ("/{}.css", ";{}.css", "%2f{}.css", "%3f{}.css", "%0a{}.css")
RAROS = "'\"<x>"
_ES_DE_CACHE = re.compile(r"(?i)^(?:age|(?:x-|cf-|cdn-)[\w-]*cache[\w-]*|x-varnish|x-served-by)$")
_YA_GUARDADA = re.compile(r"(?i)\b(?:hit|stale|revalidated)\b")
_REFERENCIAS = ["https://portswigger.net/web-security/web-cache-poisoning"]


def envenenable(ctx: Contexto, base: str) -> list[Hallazgo]:
    """¿Se puede dejar en la caché una página cambiada, para que les salga a los que vengan detrás?"""
    inicio, hallazgos = ctx.estado.webs[base]["inicio"], []
    for url in _paginas(ctx, base):
        r = ctx.pedir(_unica(url))
        if r is None:
            continue
        if _ya_estaba(r):
            ctx.nota(f"{base}: su caché da la misma página sea cual sea el parámetro. No se ha probado a envenenarla, porque lo que se mandara les saldría a otras personas.")
            break
        if url == inicio or con_cache(r):
            hallazgos += _por_cabecera(ctx, base, url)
        if con_cache(r) and r.es_html:
            hallazgos += _por_parametro(ctx, base, url)
    return hallazgos


def _paginas(ctx: Contexto, base: str) -> list[str]:
    """La portada y, de las que pasan por una caché, una de cada forma."""
    todas, tope = una_por_forma([ctx.estado.webs[base]["inicio"], *ctx.estado.webs[base].get("con_cache", ())]), PAGINAS.get(ctx.opciones.modo, 10)
    if len(todas) > tope:
        ctx.nota(f"{base}: se miró la caché en {tope} páginas de {len(todas)}{'' if ctx.profundo else '; usa --profundo para más'}.")
    return todas[:tope]


def una_por_forma(urls: Iterable[str]) -> list[str]:
    por_forma: dict[str, str] = {}
    for url in urls:
        if not (es_estatica(url) or es_peligrosa(url)):
            por_forma.setdefault(forma(url), url)
    return list(por_forma.values())


def _unica(url: str, mas: str = "") -> str:
    return f"{url}{'&' if '?' in url else '?'}ojo{secrets.token_hex(4)}=1{mas}"


def con_cache(r: Respuesta) -> bool:
    """¿Ha pasado por una caché? Casi todas lo dicen en alguna cabecera."""
    return any(_ES_DE_CACHE.match(nombre) for nombre, _ in r.cabeceras)


def _ya_estaba(r: Respuesta) -> bool:
    """Una dirección que nadie había pedido no puede estar guardada, salvo que la caché no la mire entera."""
    return r.cabecera("age", "0").strip() not in ("0", "") or any(_ES_DE_CACHE.match(n) and _YA_GUARDADA.search(v) for n, v in r.cabeceras)


def _sale(r: Respuesta | None, texto: str) -> bool:
    return r is not None and (texto in r.texto or texto in r.cabecera("location"))


# ---- con una cabecera -------------------------------------------------------

def _por_cabecera(ctx: Contexto, base: str, url: str) -> Iterator[Hallazgo]:
    for grupo in CABECERAS:
        falsos, sitio = {c: f"ojo{secrets.token_hex(4)}.example" for c in grupo}, _unica(url)
        r = ctx.pedir(sitio, cabeceras={c: _valor(c, falso) for c, falso in falsos.items()})
        repetidas = [c for c in grupo if _sale(r, falsos[c])]
        if not repetidas:
            continue
        despues = ctx.pedir(sitio)
        guardadas = [c for c in repetidas if _sale(despues, falsos[c])]
        cabecera = (guardadas or repetidas)[0]
        donde = "la redirección" if falsos[cabecera] in r.cabecera("location") else "el contenido"
        yield (_envenenada if guardadas else _se_fia)(base, url, cabecera, falsos[cabecera], donde)
        return


def _valor(cabecera: str, falso: str) -> str:
    return f"host={falso}" if cabecera == "Forwarded" else falso


def _envenenada(base: str, url: str, cabecera: str, falso: str, donde: str) -> Hallazgo:
    sitio = _unica(url)
    return Hallazgo(
        "cache-envenenada", "Se puede envenenar la caché con una cabecera", "alta", "confirmada", base, url=url, parametro=cabecera,
        descripcion=f"La página usa el sitio que le dicen en {cabecera}, y la caché guarda el resultado para todos. Quien lo haga en la dirección de verdad cambia de dónde cargan las cosas los demás visitantes.",
        evidencia=f"tras pedirla con {cabecera}: {falso}, ese nombre sale en {donde} también sin mandar la cabecera. Se probó en una dirección inventada: la de verdad no se ha tocado",
        reproducir=f"{orden_curl(sitio, cabeceras={cabecera: _valor(cabecera, falso)})}; {orden_curl(sitio)}",
        remedio="No uses esa cabecera, o haz que la caché la tenga en cuenta para distinguir una página de otra.", referencias=_REFERENCIAS)


def _se_fia(base: str, url: str, cabecera: str, falso: str, donde: str) -> Hallazgo:
    return Hallazgo(
        "cabecera-host", f"La página se fía de {cabecera}", "baja", "revisar", base, url=url,
        descripcion="No se queda guardado para otros visitantes, pero si se usa para los enlaces de recuperar la contraseña puede llegar a ser grave: pide uno de una cuenta tuya y mira adónde lleva.",
        evidencia=f"{cabecera}: {falso} aparece en {donde}", reproducir=orden_curl(_unica(url), cabeceras={cabecera: _valor(cabecera, falso)}),
        remedio="Usa un nombre de host fijo en la configuración.", referencias=["https://portswigger.net/web-security/host-header"])


# ---- con un parámetro que la caché no mira ------------------------------------

def _por_parametro(ctx: Contexto, base: str, url: str) -> Iterator[Hallazgo]:
    marcas = {n: f"ojo{secrets.token_hex(4)}" for n in DE_ANUNCIOS}
    todos = ctx.pedir(_unica(url, "".join(f"&{n}={m}" for n, m in marcas.items())))
    for nombre in (n for n, m in marcas.items() if _sale(todos, m)):
        marca, sitio = f"ojo{secrets.token_hex(4)}", _unica(url)
        con_algo = f"{sitio}&{nombre}={marca}{quote(RAROS)}"
        ctx.pedir(con_algo)
        if not _sale(despues := ctx.pedir(sitio), marca):
            continue
        ejecuta = f"{marca}{RAROS}" in despues.texto
        yield Hallazgo(
            "cache-envenenada", "Se puede envenenar la caché con un parámetro de publicidad", "alta" if ejecuta else "baja", "confirmada", base, url=url, parametro=nombre,
            descripcion=f"La caché no mira {nombre}, pero la página lo repite: lo que ponga uno les sale a todos los que la abran después."
                        + (" Como no se escapa, puede llevar código que se ejecute en su navegador." if ejecuta else " Se escapa bien, así que solo sirve para cambiar un texto o una dirección."),
            evidencia=f"tras pedirla con {nombre}={marca}, esa marca sale también sin mandarlo{', con < y comillas sin escapar' if ejecuta else ''}. Se probó en una dirección inventada: la de verdad no se ha tocado",
            reproducir=f"{orden_curl(con_algo)}; {orden_curl(sitio)}", remedio=f"Haz que la caché tenga en cuenta {nombre}, o que la página no lo repita.", referencias=_REFERENCIAS)
        return


# ---- lo de una cuenta, guardado para cualquiera -------------------------------

def indiscreta(ctx: Contexto, base: str, sesion: Sesion, urls: Iterable[str]) -> list[Hallazgo]:
    """¿Guarda la caché la página de una cuenta si se pide como si fuera un fichero de estilo?"""
    propias = [u for u in urls if base_de(u) == base and not urlsplit(u).query]
    for url in una_por_forma([sesion.casa, *propias])[:DE_CUENTA.get(ctx.opciones.modo, 4)]:
        if h := _disfrazada(ctx, base, sesion, url):
            return [h]  # con una basta: la caché es la misma
    return []


def _disfrazada(ctx: Contexto, base: str, sesion: Sesion, url: str) -> Hallazgo | None:
    def pedir(donde: str, quien: Sesion | None) -> Respuesta | None:
        with ctx.cliente.como(quien):
            return ctx.pedir(donde, seguir=True)

    def trampa(disfraz: str) -> str:
        return url.partition("?")[0].rstrip("/") + disfraz.format(f"ojo{secrets.token_hex(4)}")

    dentro, fuera = pedir(url, sesion), pedir(url, None)
    if dentro is None or fuera is None or dentro.estado != 200 or not (suyo := lo_dicho(dentro) - lo_dicho(fuera)):
        return None
    for disfraz in DISFRACES:
        puesta = trampa(disfraz)
        # Con otro nombre que la cuenta no ha pedido no tiene que salir: si sale, no es cosa de la caché.
        if ensena(pedir(puesta, sesion), suyo) and ensena(pedir(puesta, None), suyo) and not ensena(pedir(trampa(disfraz), None), suyo):
            otra = trampa(disfraz)
            return Hallazgo(
                "cache-indiscreta", "La caché enseña a cualquiera la página de una cuenta", "alta", "confirmada", base, url=url,
                descripcion="Pidiendo la página como si fuera un fichero de estilo, el sitio la enseña igual y la caché la guarda para todos. Basta con que alguien abra un enlace así para que otra persona lea después sus datos.",
                evidencia="la cuenta A abrió su página con un final inventado en .css y, después, sin ninguna sesión salió lo mismo; con otro final que nadie había pedido no sale",
                reproducir=f"{sesion.para_repetir(orden_curl(otra), otra)}; {orden_curl(otra)}", remedio="Contesta 404 a las rutas que no existen, y que la caché haga caso de Cache-Control y no del final de la dirección.",
                referencias=["https://portswigger.net/web-security/web-cache-deception"])
    return None
