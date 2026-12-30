"""Abre las páginas en un navegador que no se ve: lo que solo monta el JavaScript, una foto de cada sitio y fallos en su propio código."""

from __future__ import annotations

import re
import secrets
from collections import deque
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, urldefrag, urlsplit

from .. import navegador
from ..analisis.html import leer_pagina
from ..analisis.parametros import es_estatica, es_peligrosa, forma
from ..analisis.puntos import Punto
from ..modelo import Hallazgo, cuenta, limpiar, para_abrir
from ..motor import Contexto, Omitida
from ..navegador import BIBLIOTECAS, Navegador
from ..red import escapar_url
from ..sesion import Sesion
from .comun import base_de, webs_principales
from .rastreo import Cosecha, incorporar, rastrear

SITIOS = {"normal": 60, "profundo": 400}
A_FONDO = {"normal": 20, "profundo": 400}  # de esos, en cuántos se mira algo más que la portada
PAGINAS = {"normal": 8, "profundo": 40}
_NO_ES_PAGINA = re.compile(r"(?i)\.(?:m?js|json|txt|xml|pdf|zip|gz|csv|docx?|xlsx?|rss|atom|map)$")
_REFERENCIA = "https://portswigger.net/web-security/cross-site-scripting/dom-based"
# De la más corriente a la más rara: en el texto, en un atributo, dentro de un guion y en un enlace.
CARGAS = ("<img src onerror=alert({m})>", "\"><img src onerror=alert({m})>", "'><img src onerror=alert({m})>", "</script><img src onerror=alert({m})>", "</textarea></title></style><img src onerror=alert({m})>",
          "';alert({m});//", "\";alert({m});//", "<svg onload=alert({m})>", "\" autofocus onfocus=alert({m}) x=\"", "' autofocus onfocus=alert({m}) x='")

# Cómo se le habla al molde de todos los objetos a través de una dirección, según quién la lea.
MOLDES = ("__proto__[{n}]={v}", "__proto__.{n}={v}", "constructor[prototype][{n}]={v}")
# Ajustes que leen bibliotecas corrientes aunque nadie se los haya dado. Puestos en el molde, ejecutan lo que lleven.
USOS = {"transport_url": "data:,alert({m})//", "innerHTML": "<img src onerror=alert({m})>", "html": "<img src onerror=alert({m})>", "template": "<img src onerror=alert({m})>",
        "src": "data:,alert({m})//", "srcdoc": "<script>alert({m})</script>", "url": "data:,alert({m})//", "hitCallback": "alert({m})", "sequence": "alert({m})-",
        "sourceURL": "\u2028\u2029alert({m})", "onload": "alert({m})"}
USO_APARTE = {"value": "data:,alert({m})//"}  # este rompe Object.defineProperty, y con él puesto no se vería ninguno de los otros


@dataclass
class Visto:
    """Lo que un hilo ve de un sitio."""
    urls: dict[str, str] = field(default_factory=dict)
    formularios: list[dict] = field(default_factory=list)
    fallos: list[Hallazgo] = field(default_factory=list)
    fuera: set[str] = field(default_factory=set)  # sitios ajenos de los que saca su JavaScript
    paginas: int = 0
    error: str = ""
    cosecha: Cosecha | None = None


def ejecutar(ctx: Contexto) -> str:
    nav = ctx.navegador
    if nav is None:
        raise Omitida(navegador.falta() or "el navegador no llega a arrancar")
    sitios, tope = webs_principales(ctx), SITIOS.get(ctx.opciones.modo, 60)
    if len(sitios) > tope:
        ctx.nota(f"En el navegador se abrieron {tope} sitios de {len(sitios)}{'' if ctx.profundo else '; usa --profundo para más'}.")
    (ctx.carpeta / "fotos").mkdir(mode=0o700, exist_ok=True)
    antes, paginas, a_fondo = set(ctx.estado.urls), 0, set(sitios[:A_FONDO.get(ctx.opciones.modo, 20)])
    for base, visto in ctx.paralelo(lambda b: _sitio(ctx, nav, b, b in a_fondo), sitios[:tope], navegador.A_LA_VEZ, "sitios abiertos"):
        paginas += visto.paginas
        if visto.error:
            ctx.nota(f"{base} no se pudo abrir en el navegador: {limpiar(visto.error, 150)}.")
        if visto.fuera:
            ctx.nota(f"{base} carga su JavaScript de {', '.join(sorted(visto.fuera)[:4])}, que no está en tu alcance: puede que en el navegador no se viera entera.")
        if (foto := Path("fotos") / _nombre(base)) and (ctx.carpeta / foto).exists():
            ctx.estado.webs[base]["foto"] = str(foto)
        incorporar(ctx, base, visto.cosecha)
        for h in visto.fallos:
            ctx.hallazgo(h)
    nuevas = len(set(ctx.estado.urls) - antes)
    return f"{cuenta(paginas, 'página abierta', 'páginas abiertas')}, {cuenta(nuevas, 'dirección', 'direcciones')} que no se veían en el HTML"


def _nombre(base: str) -> str:
    return re.sub(r"[^\w.-]+", "_", base.partition("//")[2]) + ("" if base.startswith("https:") else "_http") + ".jpg"


def _sitio(ctx: Contexto, nav: Navegador, base: str, a_fondo: bool) -> Visto:
    inicio = ctx.estado.webs[base]["inicio"]
    conocidas = {inicio, *ctx.estado.urls}
    visto = abrir(ctx, nav, base, [inicio, *(_paginas(ctx, base) if a_fondo else ())], PAGINAS.get(ctx.opciones.modo, 8) if a_fondo else 1, foto=ctx.carpeta / "fotos" / _nombre(base))
    visto.cosecha = rastrear(ctx, base, [u for u in visto.urls if u not in conocidas], solo_enlaces=True, ya=conocidas, origen="navegador")
    visto.cosecha.formularios = visto.formularios + visto.cosecha.formularios
    return visto


def _paginas(ctx: Contexto, base: str) -> list[str]:
    """Primero, una de cada JavaScript distinto: es ahí donde puede haber algo que leyendo no se vea."""
    todas = sorted((u for u in ctx.estado.urls if base_de(u) == base), key=lambda u: (urlsplit(u).path.count("/"), len(u), u))
    return [u for u in dict.fromkeys([*ctx.estado.webs[base].get("con_codigo", {}).values(), *todas]) if _se_abre(u)]


def _se_abre(url: str) -> bool:
    return not (es_estatica(url) or es_peligrosa(url) or _NO_ES_PAGINA.search(urlsplit(url).path) or "${" in url)


def abrir(ctx: Contexto, nav: Navegador, base: str, paginas: Iterable[str], tope: int, sesion: Sesion | None = None, foto: Path | None = None) -> Visto:
    """Abre una de cada forma y sigue por los enlaces que solo aparecen al montarse. No pulsa nada."""
    visto, cola, hechas, sabidas = Visto(), deque(paginas), set(), set(ctx.estado.urls)
    while cola and visto.paginas < tope:
        url = cola.popleft()
        if forma(url) in hechas:
            continue
        hechas.add(forma(url))
        v = nav.visitar(url, sesion, foto if not visto.paginas else None)
        if v is None:
            continue
        visto.paginas += 1
        if v.error and not v.html:
            visto.error = visto.error or v.error
            continue
        visto.error = ""
        pagina = leer_pagina(v.html, v.url)
        for enlace in [*pagina.enlaces, *(u for metodo, u in v.pedidas if metodo in ("GET", "POST"))]:
            _apuntar(ctx, visto, enlace)
            if enlace in pagina.enlaces and enlace not in sabidas and base_de(enlace) == base and ctx.alcance.permite_url(escapar_url(enlace)) and _se_abre(enlace):
                cola.append(enlace)
        visto.fuera |= {h for _, u in v.pedidas if urlsplit(u).path.endswith((".js", ".mjs")) and not ctx.alcance.permite_url(u) and (h := urlsplit(u).hostname or "") and h not in BIBLIOTECAS}
        visto.formularios += [f for f in pagina.formularios if ctx.alcance.permite_url(escapar_url(f["accion"]))]
        if "<script" in v.html:
            visto.fallos += _en_su_codigo(ctx, nav, base, url, sesion)
            if all(h.tipo != "prototipo-contaminable" for h in visto.fallos) and (h := _en_el_molde(nav, base, url, sesion)):  # la biblioteca es la misma en todas: con una basta
                visto.fallos.append(h)
    return visto


def _apuntar(ctx: Contexto, visto: Visto, url: str) -> None:
    try:
        url = escapar_url(urldefrag(url).url)
        if ctx.alcance.permite_url(url) and not es_estatica(url):
            visto.urls.setdefault(url, "navegador")
    except ValueError:
        pass


# ---- fallos en el propio JavaScript ----------------------------------------

def _en_su_codigo(ctx: Contexto, nav: Navegador, base: str, url: str, sesion: Sesion | None) -> list[Hallazgo]:
    """¿Escribe en la página, como si fuera código, lo que lee de su propia dirección? El aviso solo sale en este navegador."""
    url = urldefrag(url).url
    if _salta(nav, lambda carga: f"{url}#{quote(carga, safe='')}", sesion):
        return [_del_codigo(base, url, "#", f"{url}#{CARGAS[0].format(m=1)}", "lo que va detrás de la almohadilla")]
    punto = Punto(url)
    nombres = list(dict.fromkeys(n for n, _ in punto.parametros))[:8]

    def con(cuales: Sequence[str], carga: str) -> str:
        otro = punto
        for n in cuales:
            otro = otro.con(n, quote(carga, safe=""))
        return otro.url
    if not nombres or not _salta(nav, lambda carga: con(nombres, carga), sesion):
        return []
    fallos = []
    for n in nombres:
        carga = CARGAS[0].format(m=1)
        if _salta(nav, lambda c, n=n: con([n], c), sesion) and (r := ctx.pedir(con([n], carga))) is not None and carga not in r.texto:  # si ya viene así del servidor, lo dice otra fase
            fallos.append(_del_codigo(base, url, n, con([n], carga), f"el parámetro {limpiar(n, 60)}"))
    return fallos


def _salta(nav: Navegador, direccion: Callable[[str], str], sesion: Sesion | None) -> bool:
    return _salta_en(nav, lambda marca: direccion(CARGAS[0].format(m=marca)), sesion)


def _salta_en(nav: Navegador, direccion: Callable[[int], str], sesion: Sesion | None) -> bool:
    marca = secrets.randbelow(900_000) + 100_000
    v = nav.visitar(direccion(marca), sesion)
    return v is not None and str(marca) in v.avisos


def _del_codigo(base: str, url: str, parametro: str, prueba: str, que: str) -> Hallazgo:
    return Hallazgo(
        "xss-dom", "XSS en el JavaScript de la página", "media", "confirmada", base, url=url, parametro=parametro, reproducir=para_abrir(prueba),
        descripcion=f"El código de la página lee {que} y lo escribe en ella sin limpiarlo. Quien abra un enlace preparado ejecutará lo que lleve dentro, y el servidor puede ni enterarse.",
        evidencia="en un navegador de verdad se ejecutó: salió el aviso que se le puso", remedio="Usa textContent en vez de innerHTML, o limpia el texto antes de escribirlo.", referencias=[_REFERENCIA])


def _en_el_molde(nav: Navegador, base: str, url: str, sesion: Sesion | None) -> Hallazgo | None:
    """¿Deja su JavaScript que la dirección le añada cosas al molde del que salen todos los objetos?"""
    url = urldefrag(url).url
    nombre = f"ojo{secrets.token_hex(3)}"
    # Todas las formas en una sola visita, cada una con su nombre: el que aparezca dice cuál funciona.
    formas = {f"{nombre}{sitio}{i}": (sitio, molde) for sitio in "qh" for i, molde in enumerate(MOLDES)}

    def con(sitio: str, piezas: Iterable[str]) -> str:
        texto = quote("&".join(piezas), safe="[]=&.")
        return f"{url}#{texto}" if sitio == "h" else f"{url}{'&' if '?' in url else '?'}{texto}"
    juntas = {sitio: [molde.format(n=n, v=1) for n, (s, molde) in formas.items() if s == sitio] for sitio in "qh"}
    visto = nav.visitar(con("q", juntas["q"]) + con("h", juntas["h"]).removeprefix(url), sesion)
    if visto is None or not (n := next((n for n in formas if n in visto.molde), "")):
        return None
    sitio, molde = formas[n]
    prueba = con(sitio, [molde.format(n=n, v=1)])
    if (sola := nav.visitar(prueba, sesion)) is None or n not in sola.molde:
        return None
    for usos in (USOS, USO_APARTE):
        marcas = {str(secrets.randbelow(900_000) + 100_000): ajuste for ajuste in usos}  # cada uno con su número: el aviso dice cuál ha sido
        visto = nav.visitar(con(sitio, [molde.format(n=a, v=usos[a].format(m=m)) for m, a in marcas.items()]), sesion)
        for ajuste in (marcas[m] for m in (visto.avisos if visto else ()) if m in marcas):
            def solo(m: int, ajuste: str = ajuste, carga: str = usos[ajuste]) -> str:
                return con(sitio, [molde.format(n=ajuste, v=carga.format(m=m))])
            if _salta_en(nav, solo, sesion):
                return _del_molde(base, url, molde, solo(1), ajuste)
    return _del_molde(base, url, molde, prueba)


def _del_molde(base: str, url: str, molde: str, prueba: str, ajuste: str = "") -> Hallazgo:
    comun = "El código de la página convierte su dirección en objetos sin apartar los nombres especiales. Con uno de ellos, quien prepara un enlace le añade una propiedad a todos los objetos de la página a la vez."
    return Hallazgo(
        "prototipo-contaminable", "La dirección puede cambiar todos los objetos de la página (prototype pollution)", "media" if ajuste else "baja", "confirmada", base, url=url,
        parametro=molde.partition("[")[0].partition(".")[0], reproducir=para_abrir(prueba, "" if ajuste else "Object.keys(Object.prototype)"),
        descripcion=f"{comun} Aquí basta para ejecutar código: la página usa «{ajuste}» sin que nadie se lo haya dado." if ajuste
        else f"{comun} Por sí solo no hace nada: falta encontrar un ajuste que la página lea de ahí y con el que ejecute algo. Se probaron {len(USOS) + len(USO_APARTE)} de los más corrientes.",
        evidencia="en un navegador de verdad se ejecutó: salió el aviso que se le puso" if ajuste else "en un navegador de verdad, la propiedad inventada apareció en Object.prototype",
        remedio="Aparta los nombres __proto__, constructor y prototype al leer la dirección, o guarda lo leído en Object.create(null) o en un Map.", referencias=["https://portswigger.net/web-security/prototype-pollution/client-side"])


# ---- los que ya parecían un fallo ------------------------------------------

def confirmar(ctx: Contexto, sospechas: Sequence[tuple[Punto, Hallazgo]]) -> None:
    """Prueba en el navegador los XSS que hasta ahora solo lo parecían."""
    nav = ctx.navegador if sospechas else None
    if nav is None:
        return
    sesion = ctx.cliente.sesion
    for (_, h), prueba in ctx.paralelo(lambda s: _que_se_ejecuta(ctx, nav, *s, sesion), sospechas, navegador.A_LA_VEZ, "comprobando en un navegador"):
        if prueba is None:
            h.evidencia += "; en un navegador no se ejecutó con las pruebas de siempre"
            continue
        h.titulo, h.confianza, h.reproducir = "XSS reflejado", "confirmada", para_abrir(prueba.url) if prueba.cuerpo is None else prueba.curl()
        h.descripcion = "El navegador ejecuta como código lo que llega en el parámetro: quien abra un enlace preparado se lo está dando a quien lo hizo."
        h.evidencia += "; en un navegador de verdad se ejecutó"


def _que_se_ejecuta(ctx: Contexto, nav: Navegador, punto: Punto, h: Hallazgo, sesion: Sesion | None) -> Punto | None:
    from .envios import contar
    for carga in CARGAS:
        marca = secrets.randbelow(900_000) + 100_000
        prueba = punto.con(h.parametro, quote(carga.format(m=marca), safe=""))
        if prueba.cuerpo is not None and contar(ctx, punto) is None:
            return None
        v = nav.visitar(prueba.url, sesion, formulario=prueba.cuerpo or "")
        if v is not None and str(marca) in v.avisos:
            return prueba
    return None
