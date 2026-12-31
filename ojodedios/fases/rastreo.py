"""Recorre cada sitio, lee su JavaScript y reúne rutas, parámetros y secretos."""

from __future__ import annotations

import json
import re
from collections import Counter, deque
from collections.abc import Collection, Iterable
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urldefrag, urljoin, urlsplit

from ..analisis.html import leer_pagina
from ..analisis.js import Secreto, cubos, endpoints, mapa_de_fuentes, nombres_en_texto, ofuscado, secretos
from ..analisis.parametros import clasificar, con_hueco, es_estatica, es_peligrosa, forma, rellenar
from ..analisis.paquetes import de_mapa, de_texto
from ..analisis.personales import Personales, mirar
from ..analisis.puntos import de_formulario
from ..modelo import Hallazgo, cuenta, limpiar, orden_curl
from ..motor import Contexto
from ..red import escapar_url
from .cache import con_cache
from .comun import anotar_nombre, anotar_secreto, base_de, datos_a_la_vista, webs_principales
from .dns import resolver_nuevos
from .web import sondear_pendientes

PAGINAS = {"normal": 120, "profundo": 600}
GUIONES = {"normal": 40, "profundo": 200}
POR_FORMA = 3
LIMITE_JS = 4_000_000


@dataclass
class Cosecha:
    """Lo que un hilo encuentra en un sitio; el hilo principal lo incorpora al estado."""
    urls: dict[str, str] = field(default_factory=dict)
    formularios: list[dict] = field(default_factory=list)
    secretos: list[tuple[str, Secreto]] = field(default_factory=list)
    mapas: list[tuple[str, list[str]]] = field(default_factory=list)
    nombres: set[str] = field(default_factory=set)
    cubos: set[str] = field(default_factory=set)
    datos: list[str] = field(default_factory=list)  # páginas que contestan con datos, no con HTML
    ilegibles: list[str] = field(default_factory=list)  # JavaScript ofuscado
    personales: list[tuple[str, Personales]] = field(default_factory=list)
    cerradas: list[str] = field(default_factory=list)  # las que contestan «prohibido»
    con_cache: list[str] = field(default_factory=list)  # las que pasan por una caché
    con_codigo: dict[str, str] = field(default_factory=dict)  # huella del JavaScript → una página que lo lleva
    paquetes: dict[str, str] = field(default_factory=dict)  # paquete de npm con el que está hecho su código → dónde se ve
    ajenos: dict[str, str] = field(default_factory=dict)  # sitio de fuera del que carga código → página donde se ve
    enlazadas: set[str] = field(default_factory=set)  # las de este sitio que enseñan sus propias páginas
    visitadas: int = 0
    pendientes: int = 0


_BINARIOS = (
    "image/",
    "video/",
    "audio/",
    "font/",
    "application/pdf",
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/octet-stream",
    "application/wasm",
)
_TEXTO_LOCK = __import__("threading").Lock()
_TEXTO_CACHE: dict[bytes, tuple[frozenset[str], tuple[str, ...]]] = {}
_JS_CACHE: dict[bytes, tuple[tuple[str, ...], bool]] = {}


def _es_binario(tipo: str) -> bool:
    return tipo.startswith(_BINARIOS) and not tipo.startswith("image/svg")


def _huella(cuerpo: bytes) -> bytes:
    return __import__("hashlib").sha256(cuerpo).digest()


def _semillas_para(ctx: Contexto, base: str) -> list[str]:
    elegidas: list[str] = []
    for s in ctx.opciones.semillas:
        url = f"{base.rstrip('/')}{s}" if s.startswith("/") else s
        if base_de(url) == base and ctx.alcance.permite_url(url):
            elegidas.append(url)
    return elegidas


def ejecutar(ctx: Contexto) -> str:
    hechas: set[str] = set()
    paginas = 0
    for _ in range(2):  # el JavaScript puede revelar sitios que aún no se conocían
        bases = [b for b in webs_principales(ctx) if b not in hechas]
        hechas.update(bases)
        nuevos: list[str] = []
        for base, cosecha in ctx.paralelo(lambda b: rastrear(ctx, b, _semillas_para(ctx, b), origen="esquema"), bases, titulo="sitios recorridos"):
            paginas += cosecha.visitadas
            nuevos += incorporar(ctx, base, cosecha)
        if not nuevos:
            break
        resolver_nuevos(ctx, nuevos)
        sondear_pendientes(ctx)
    e = ctx.estado
    recuento = ((paginas, "página", "páginas"), (len(e.urls), "URL", "URLs"), (len(e.parametros), "parámetro", "parámetros"), (len(e.formularios), "formulario", "formularios"))
    return ", ".join(cuenta(*c) for c in recuento)


def rastrear(ctx: Contexto, base: str, semillas: Iterable[str] = (), solo_enlaces: bool = False, ya: Collection[str] = (), origen: str = "enlace") -> Cosecha:
    """`solo_enlaces`: sin partir de lo que ya se sabía, para ver qué le enseña el sitio a quien lo mira. `ya`: las que no hace falta volver a abrir."""
    cosecha = Cosecha()
    inicio = ctx.estado.webs[base]["inicio"]
    cola: deque[str] = deque([] if inicio in ya else [inicio])
    vistas, formas, guiones = {inicio, *ya}, Counter(), 0
    supuestas: set[str] = set()  # las que llevan un 1 donde el código pondría un dato: a saber si existen
    zonas = ctx.alcance.zonas()
    tope, tope_js = PAGINAS.get(ctx.opciones.modo, 120), GUIONES.get(ctx.opciones.modo, 40)

    def anotar(url: str, origen: str) -> None:
        """Registra la URL y, si es de este sitio y es seguro abrirla, la pone en cola."""
        try:
            url = escapar_url(urldefrag(url).url)
            propia = base_de(url) == base
        except ValueError:
            return
        if propia and origen in ("enlace", "formulario", "javascript", "navegador"):
            cosecha.enlazadas.add(url)
        if url in vistas or es_estatica(url) or not ctx.alcance.permite_url(url):
            return
        vistas.add(url)
        cosecha.urls[url] = origen
        if propia and (entera := rellenar(url)) and entera not in vistas and ctx.alcance.permite_url(entera):
            supuestas.add(entera)
            vistas.add(entera)
            url = entera
        if propia and not es_peligrosa(url) and not con_hueco(url):
            clave = forma(url)
            formas[clave] += 1
            if formas[clave] <= POR_FORMA:
                cola.append(url)

    if urlsplit(inicio).query:  # «/entrar?volver=/» tras abrir la portada: sus parámetros también cuentan
        cosecha.urls[inicio] = "portada"
    for url in semillas:
        anotar(url, origen)
    if not solo_enlaces:
        rutas, mapas = _leer_robots(ctx, base)
        for url in rutas:
            anotar(url, "robots.txt")
        for url in _leer_mapas(ctx, mapas):
            anotar(url, "sitemap")
        for url in [u for u in ctx.estado.urls if u.startswith(base)]:
            anotar(url, "histórico")

    while cola and cosecha.visitadas < tope:
        url = cola.popleft()
        es_js = urlsplit(url).path.lower().endswith((".js", ".mjs"))
        if es_js:
            guiones += 1
            if guiones > tope_js:
                continue
        r = ctx.pedir(url, seguir=True, limite=LIMITE_JS)
        cosecha.visitadas += 1
        if r is None or r.estado >= 500:
            continue
        if r.estado in (401, 403) and base_de(r.url) == base:
            cosecha.cerradas.append(r.url)
        if r.estado == 200 and con_cache(r) and base_de(r.url) == base:
            cosecha.con_cache.append(r.url)
        if url in supuestas:
            if r.estado >= 400:
                continue
            cosecha.urls[url] = "javascript"
            cosecha.enlazadas.add(url)
        if base_de(r.url) == base and ("json" in r.tipo or r.cabecera("access-control-allow-origin")):
            cosecha.datos.append(r.url)
        if _es_binario(r.tipo):
            continue
        texto = r.texto
        if r.estado == 200 and re.search(r"json|csv", r.tipo) and base_de(r.url) == base and ((p := mirar(texto)).con_claves or p.de_varios):
            cosecha.personales.append((r.url, p))
        cosecha.nombres |= nombres_en_texto(texto, zonas)
        huella = _huella(r.cuerpo)
        with _TEXTO_LOCK:
            en_cache = _TEXTO_CACHE.get(huella)
        if en_cache is None:
            hallados = (cubos(texto), tuple(secretos(texto)))
            with _TEXTO_LOCK:
                if len(_TEXTO_CACHE) >= 512:
                    _TEXTO_CACHE.clear()
                _TEXTO_CACHE[huella] = hallados
        else:
            hallados = en_cache
        cubos_vistos, secretos_vistos = hallados
        cosecha.cubos |= cubos_vistos
        cosecha.secretos += [(r.url, s) for s in secretos_vistos]
        if r.es_html:
            pagina = leer_pagina(texto, r.url)
            if pagina.codigo and base_de(r.url) == base:
                cosecha.con_codigo.setdefault(pagina.codigo, r.url)
            for enlace in [*pagina.enlaces, *pagina.scripts]:
                anotar(enlace, "enlace")
            for guion in pagina.scripts:
                if (de := urlsplit(guion).hostname) and de != urlsplit(base).hostname:
                    cosecha.ajenos.setdefault(de, r.url)
            for formulario in pagina.formularios:
                if ctx.alcance.permite_url(escapar_url(formulario["accion"])):
                    cosecha.formularios.append(formulario)
                    if formulario["metodo"] == "GET" and not formulario["clave"] and (punto := de_formulario(formulario)):
                        anotar(punto.url, "formulario")  # un buscador es un enlace con un hueco
            _desde_codigo(pagina.en_linea, base, r.url, anotar)
        elif es_js or "javascript" in r.tipo:
            _desde_codigo(texto, base, r.url, anotar)
            with _TEXTO_LOCK:
                en_js = _JS_CACHE.get(huella)
            if en_js is None:
                en_js = (tuple(de_texto(texto)), ofuscado(texto))
                with _TEXTO_LOCK:
                    if len(_JS_CACHE) >= 512:
                        _JS_CACHE.clear()
                    _JS_CACHE[huella] = en_js
            paquetes, es_ofuscado = en_js
            cosecha.paquetes |= dict.fromkeys(paquetes, r.url)
            _mapa(ctx, texto, r.url, cosecha)
            if es_ofuscado:
                cosecha.ilegibles.append(r.url)
    cosecha.pendientes = len(cola)
    return cosecha


def _desde_codigo(codigo: str, base: str, url: str, anotar) -> None:
    for ruta in endpoints(codigo):
        try:
            anotar(urljoin(url if ruta.startswith(("http", "/")) else base + "/", ruta), "javascript")
        except ValueError:
            continue


def _mapa(ctx: Contexto, codigo: str, url: str, cosecha: Cosecha) -> None:
    direccion = mapa_de_fuentes(codigo, url)
    r = ctx.pedir(direccion, limite=20_000_000) if direccion and ctx.alcance.permite_url(direccion) else None
    if r is None or r.estado != 200:
        return
    try:
        mapa = json.loads(r.texto)
        ficheros = [str(f) for f in mapa["sources"]]
    except (ValueError, KeyError, TypeError):
        return
    if ficheros:
        cosecha.mapas.append((direccion, ficheros))
    cosecha.paquetes |= dict.fromkeys(de_mapa(ficheros), direccion)
    for contenido in mapa.get("sourcesContent") or []:
        cosecha.secretos += [(direccion, s) for s in secretos(str(contenido))]


def _leer_robots(ctx: Contexto, base: str) -> tuple[list[str], list[str]]:
    """Rutas mencionadas en robots.txt y direcciones de los mapas del sitio."""
    r = ctx.pedir(f"{base}/robots.txt") if ctx.alcance.permite_url(f"{base}/robots.txt") else None
    texto = r.texto if r and r.estado == 200 and not r.es_html else ""
    rutas = re.findall(r"(?im)^[ \t]*(?:dis)?allow:[ \t]*(/[^\s*$#]*)", texto)
    mapas = re.findall(r"(?im)^[ \t]*sitemap:[ \t]*(\S+)", texto) or ["/sitemap.xml"]
    return [base + ruta for ruta in dict.fromkeys(rutas) if ruta != "/"][:200], [urljoin(base + "/", m) for m in mapas]


def _leer_mapas(ctx: Contexto, direcciones: list[str]) -> list[str]:
    urls: list[str] = []
    pendientes = direcciones[:5]
    for direccion in pendientes:  # un índice añade más mapas a la lista que se está recorriendo
        r = ctx.pedir(direccion) if ctx.alcance.permite_url(direccion) else None
        if r and r.estado == 200 and not r.es_html:
            encontradas = [u.replace("&amp;", "&") for u in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", r.texto)]
            pendientes += [u for u in encontradas if u.endswith(".xml") and u not in pendientes][:max(0, 10 - len(pendientes))]
            urls += [u for u in encontradas if not u.endswith(".xml")]
    return urls[:500]


# ---- incorporación al estado -----------------------------------------------

def anotar_parametros(ctx: Contexto, url: str, origen: str, metodo: str = "GET", campos: list[dict] | None = None) -> None:
    partes = urlsplit(url)
    ruta = f"{base_de(url)}{partes.path or '/'}"
    pares = [(c["nombre"], c["valor"]) for c in campos] if campos is not None else parse_qsl(partes.query, keep_blank_values=True)
    for nombre, valor in pares:
        clave = f"{metodo} {ruta} {nombre}"
        previo = ctx.estado.parametros.get(clave)
        if previo is None or (not previo["valor"] and valor):
            ctx.estado.parametros[clave] = {"url": url, "metodo": metodo, "nombre": nombre, "valor": valor[:300],
                                            "clases": clasificar(nombre, valor), "origen": origen}


def apuntar(ctx: Contexto, cosecha: Cosecha) -> list[dict]:
    """Las direcciones y los formularios que se han visto. Devuelve los formularios que no se conocían."""
    for url, origen in cosecha.urls.items():
        fuentes = ctx.estado.urls.setdefault(url, [])
        if origen not in fuentes:
            fuentes.append(origen)
        anotar_parametros(ctx, url, origen)
    conocidos = {(f["accion"], f["metodo"], tuple(c["nombre"] for c in f["campos"])) for f in ctx.estado.formularios}
    nuevos = []
    for f in cosecha.formularios:
        clave = (f["accion"], f["metodo"], tuple(c["nombre"] for c in f["campos"]))
        if clave not in conocidos:
            conocidos.add(clave)
            nuevos.append(f)
            anotar_parametros(ctx, f["accion"], "formulario", f["metodo"], f["campos"])
    ctx.estado.formularios += nuevos
    return nuevos


def incorporar(ctx: Contexto, base: str, cosecha: Cosecha) -> list[str]:
    apuntar(ctx, cosecha)
    for url in cosecha.ilegibles[:3]:
        ctx.nota(f"{url} está ofuscado: leyéndolo no se ven las rutas que usa. Ábrelo en el navegador, con la pestaña de red, para verlas.")
    for url, secreto in cosecha.secretos:
        anotar_secreto(ctx, base, url, secreto)
    for url, ficheros in cosecha.mapas:
        ctx.hallazgo(Hallazgo(
            "mapa-de-fuentes", "Código fuente original accesible (source map)", "baja", "confirmada", base, url=url,
            descripcion="El mapa permite reconstruir el código sin minificar, con sus comentarios y rutas internas.",
            evidencia=limpiar(f"{cuenta(len(ficheros), 'fichero', 'ficheros')}, por ejemplo: {', '.join(ficheros[:4])}"), reproducir=orden_curl(url),
            remedio="No publiques los ficheros .map en producción."))
    for url, p in cosecha.personales:
        ctx.hallazgo(datos_a_la_vista(base, url, p))
    ctx.estado.webs[base]["datos"] = list(dict.fromkeys([*ctx.estado.webs[base].get("datos", []), *cosecha.datos]))
    for clave, urls in (("cerradas", cosecha.cerradas), ("con_cache", cosecha.con_cache)):
        if urls:
            ctx.estado.webs[base][clave] = list(dict.fromkeys([*ctx.estado.webs[base].get(clave, []), *urls]))
    ctx.estado.webs[base]["con_codigo"] = cosecha.con_codigo | ctx.estado.webs[base].get("con_codigo", {})
    if cosecha.paquetes:
        ctx.estado.webs[base]["paquetes"] = cosecha.paquetes | ctx.estado.webs[base].get("paquetes", {})
    if cosecha.ajenos:
        ctx.estado.webs[base]["ajenos"] = cosecha.ajenos | ctx.estado.webs[base].get("ajenos", {})
    if cosecha.cubos:
        ctx.estado.webs[base]["cubos"] = sorted(cosecha.cubos.union(ctx.estado.webs[base].get("cubos", ())))
    if cosecha.pendientes:
        ctx.nota(f"{base}: sin visitar {cuenta(cosecha.pendientes, 'página', 'páginas')} por el límite de {PAGINAS.get(ctx.opciones.modo, 120)} por sitio.")
    return [n for n in cosecha.nombres if anotar_nombre(ctx, n, "rastreo")]
