"""¿Comprueba el servidor la firma del token con que reconoce a cada cuenta? Se prueba con la propia: quién eres no cambia, solo la firma."""

from __future__ import annotations

import json
import re
import secrets
from collections.abc import Iterable, Iterator
from urllib.parse import unquote, urlsplit

from ..analisis.comparar import ensena, lo_dicho
from ..analisis.firmas import a_base64, con_su_clave, de_base64, los_jwt, publicas, rehacer
from ..modelo import Hallazgo, orden_curl
from ..motor import Contexto
from ..red import Respuesta
from ..sesion import LA_TUYA, TOKEN_CAMBIADO, Sesion
from .cache import una_por_forma

PAGINAS = {"normal": 10, "profundo": 40}
A_FONDO = 3  # en cuántas de esas, si dependen del token, se prueba todo
DONDE_LAS_PUBLICAN = ("/.well-known/jwks.json", "/jwks.json", "/.well-known/openid-configuration")
_OTRO = "ojo"  # lo que se manda para no mandar ninguno


def sin_comprobar(ctx: Contexto, base: str, sesion: Sesion, urls: Iterable[str]) -> list[Hallazgo]:
    paginas = una_por_forma([sesion.casa, *urls])[:PAGINAS.get(ctx.opciones.modo, 10)]
    tokens = {token: nombre for nombre, valor in sesion.firmados() for token in los_jwt(unquote(valor))}
    return [h for token, nombre in tokens.items() if (h := _mirar(ctx, base, sesion, nombre, token, paginas))]


def _mirar(ctx: Contexto, base: str, sesion: Sesion, nombre: str, token: str, paginas: list[str]) -> Hallazgo | None:
    def abrir(url: str, con: str) -> Respuesta | None:
        with ctx.cliente.como(sesion.cambiando(token, con)):  # una copia: si el servidor borra la cookie, la buena no se entera
            return ctx.pedir(url, seguir=True)

    a_fondo = 0
    for url in paginas:
        dentro, sin_el = abrir(url, token), abrir(url, _OTRO)
        if dentro is None or sin_el is None or dentro.estado != 200 or not (suyo := lo_dicho(dentro) - lo_dicho(sin_el)):
            continue  # se ve igual sin él: no dice nada
        for como, otro in _trucos(ctx, base, token):
            if ensena(abrir(url, otro), suyo) and ensena(abrir(url, otro), suyo) and not ensena(abrir(url, _OTRO), suyo):
                return _hallazgo(base, url, nombre, como, sesion)
        a_fondo += 1
        if a_fondo == A_FONDO:
            break
    return None


def _trucos(ctx: Contexto, base: str, token: str) -> Iterator[tuple[str, str]]:
    """(qué se le ha hecho, el token). Siempre con los mismos datos dentro."""
    try:
        cabecera, datos, firma = token.split(".")
        dice, largo = json.loads(de_base64(cabecera)), len(de_base64(firma))
        alg = str(dice.get("alg", ""))
    except (ValueError, AttributeError):
        return
    if not largo:
        return  # no lleva firma: eso ya se dice sin preguntar a nadie
    yield "con la firma cambiada por otra al azar", f"{cabecera}.{datos}.{a_base64(secrets.token_bytes(largo))}"
    for nada in ("none", "None", "NONE", "nOnE"):
        yield f"sin firma y diciendo que no la lleva («alg»: «{nada}»)", rehacer(dice | {"alg": nada}, datos)
    if "kid" in dice:
        for ruta in ("/dev/null", "../../../../../../../../dev/null"):
            yield "firmado con una clave vacía, la del fichero /dev/null que se le pone en «kid»", rehacer(dice | {"alg": "HS256", "kid": ruta}, datos, b"")
    if alg[:2] in ("RS", "PS", "ES"):
        for clave in _las_publicas(ctx, base):
            yield "firmado con la clave pública del sitio, como si fuera una secreta", rehacer(dice | {"alg": "HS256"}, datos, clave)
        yield "firmado con una clave inventada que va escrita dentro del propio token («jwk»)", con_su_clave(dice, datos)


def _las_publicas(ctx: Contexto, base: str) -> Iterator[bytes]:
    for ruta in DONDE_LAS_PUBLICAN:
        r = ctx.pedir(base + ruta) if ctx.alcance.permite_url(base + ruta) else None
        if r is None or r.estado != 200 or r.es_html:
            continue
        if '"jwks_uri"' in r.texto:
            try:
                otra = json.loads(r.texto)["jwks_uri"]
                r = ctx.pedir(otra) if ctx.alcance.permite_url(otra) and urlsplit(otra).path not in DONDE_LAS_PUBLICAN else None
            except (ValueError, KeyError, TypeError, AttributeError):
                continue
        for clave in publicas(r.texto) if r else ():
            yield clave.encode()
            yield clave.strip().encode()


def _hallazgo(base: str, url: str, nombre: str, como: str, sesion: Sesion) -> Hallazgo:
    return Hallazgo(
        "firma-sin-comprobar", "El servidor se cree cualquier token de sesión, sin comprobar su firma", "critica", "confirmada", base, url=url, parametro=nombre,
        descripcion="El token dice quién eres y la firma demuestra que no lo has escrito tú. Como nadie la comprueba bien, cualquiera puede escribir uno con el nombre de otra persona, o de quien administra, y entrar como ella.",
        evidencia=f"{como}, la página de la cuenta {sesion.nombre} se sigue abriendo; sin el token, no", reproducir=re.sub(f"((?:{re.escape(nombre)}=|: Bearer )){LA_TUYA}", rf"\1{TOKEN_CAMBIADO}", sesion.para_repetir(orden_curl(url), url)),
        remedio="Comprueba la firma en cada petición, con el algoritmo y la clave que fija el servidor y no con los que diga el token.", referencias=["https://portswigger.net/web-security/jwt"])
