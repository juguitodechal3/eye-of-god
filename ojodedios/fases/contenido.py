"""Ficheros, consolas y rutas que no están enlazados pero contestan."""

from __future__ import annotations

import base64
import heapq
import json
import re
import secrets
import tempfile
import threading
import time
from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from .. import externas
from ..alcance import dominio_registrable, es_ip, es_privada
from ..analisis import avisar
from ..analisis.html import leer_pagina
from ..analisis.parametros import es_peligrosa
from ..analisis.web import huella_cuerpo
from ..firmas.exposiciones import CARPETAS, COPIAS, EXPOSICIONES, INTERES, LISTADO, Exposicion
from ..modelo import Hallazgo, cuenta, limpiar, orden_curl
from ..motor import Contexto
from ..red import ErrorPeticion, Respuesta
from ..ritmo import Cancelado
from . import graphql
from .comun import base_de, direccion_base, puerto_de, ruta_autorizada, webs_principales
from .graphql import RUTAS_GRAPHQL

DICCIONARIO = Path("/usr/share/seclists/Discovery/Web-Content/common.txt")
SITIOS = 8  # en modo normal, con cuántos se usa el diccionario
SEGUNDOS = {"normal": 600, "profundo": 3600}  # por sitio, con todas sus carpetas
POR_DENTRO = {"normal": 20, "profundo": 80}  # carpetas de cada sitio en las que se entra
HONDO = 3  # una carpeta dentro de otra, y dentro de otra
TANTEOS = 200  # peticiones por sitio para saber si una ruta que no redirige es una carpeta
RUTAS_POR_VUELTA = 500
CALMAS = 5  # respuestas 429 con las que se deja en paz al sitio
CORTES = 10  # peticiones sin respuesta con las que se deja una carpeta, si son al menos una de cada cuatro
CALIBRE = (("/", ""), ("/", "/"), ("/", ".php"), ("/.", ""), ("/", ".zip"))  # formas de las rutas inventadas
NOMBRES_DE_COPIA = ("backup", "www", "site", "web", "db", "dump", "database")
# Las que se prueban en un sitio, más o menos: para saber por dónde se va.
RUTAS = (len(CALIBRE) + sum(len(e.rutas) for e in EXPOSICIONES if not e.puertos) + len(NOMBRES_DE_COPIA) * len(COPIAS) + len(CARPETAS)
         + len(RUTAS_GRAPHQL) + len(INTERES))
_DELICADO = re.compile(r"(?i)pass|secret|token|key|credential|private|dsn|_url$")


@dataclass
class Muestra:
    """Respuesta a una ruta inventada: `antes` + marca + `despues`."""
    antes: str
    marca: str
    despues: str
    respuesta: Respuesta

    def igual(self, r: Respuesta, ruta: str) -> bool:
        """¿Es esta misma página, cambiando la ruta inventada por la pedida?

        Muchos sitios la repiten en el texto, así que no basta con comparar tal cual.
        """
        if r.estado != self.respuesta.estado or not (ruta.startswith(self.antes) and ruta.endswith(self.despues)):
            return False
        medio = ruta[len(self.antes):len(ruta) - len(self.despues)]
        return _firma(r) == _firma(self.respuesta, self.marca, medio)


@dataclass
class Referencia:
    """Cómo contesta un sitio a algo que no existe. Todo lo demás se compara con esto."""
    muestras: list[Muestra] = field(default_factory=list)

    def inexistente(self, r: Respuesta, ruta: str) -> bool:
        return r.estado in (404, 410, 429) or r.estado >= 500 or any(m.igual(r, ruta) for m in self.muestras)

    def ya_contiene(self, patron: re.Pattern) -> bool:
        return any(patron.search(m.respuesta.cuerpo) for m in self.muestras)


def _firma(r: Respuesta, viejo: str = "", nuevo: str = "") -> tuple:
    """Resumen de la respuesta, cambiando antes un texto por otro."""
    texto, destino = (r.texto.replace(viejo, nuevo), r.destino.replace(viejo, nuevo)) if viejo else (r.texto, r.destino)
    return r.estado, huella_cuerpo(texto, urlsplit(r.url).hostname or ""), destino


def referencia_de(ctx: Contexto, raiz: str) -> Referencia | None:
    referencia = Referencia()
    marca = f"ojo{secrets.token_hex(5)}"
    for antes, despues in CALIBRE:
        ruta = f"{antes}{marca}{despues}"
        if ctx.alcance.permite_url(raiz + ruta):
            r = ctx.pedir(raiz + ruta)
            if r is not None:
                referencia.muestras.append(Muestra(antes, marca, despues, r))
    return referencia if referencia.muestras else None


# ---- fase ------------------------------------------------------------------

def ejecutar(ctx: Contexto) -> str:
    bases = webs_principales(ctx)
    antes = len(ctx.estado.hallazgos)
    conocidas = {r["url"] for r in ctx.estado.rutas}  # las hay si se reanuda una fase cortada
    for base, resultado in ctx.paralelo(lambda b: _explorar(ctx, b), bases, titulo="rutas probadas", pasos=RUTAS):
        if resultado is None:
            ctx.nota(f"{base} no permitió calibrar qué es un «no existe»; no se buscó contenido en él.")
            continue
        hallazgos, rutas, endpoints = resultado
        for h in hallazgos:
            ctx.hallazgo(h)
        ctx.estado.rutas += [r for r in rutas if r["url"] not in conocidas]
        for url in endpoints:
            ctx.estado.urls.setdefault(url, ["openapi"])
    if elegidas := _con_diccionario(ctx, bases):
        _diccionario_grande(ctx, elegidas)
    hallazgos = cuenta(len(ctx.estado.hallazgos) - antes, "hallazgo", "hallazgos")
    return f"{cuenta(len(ctx.estado.rutas), 'ruta de interés', 'rutas de interés')}, {hallazgos} en {cuenta(len(bases), 'sitio', 'sitios')}"


def _explorar(ctx: Contexto, base: str) -> tuple[list[Hallazgo], list[dict], list[str]] | None:
    raiz = base + ruta_autorizada(ctx, base)
    referencia = referencia_de(ctx, raiz)
    if referencia is None:
        return None
    endpoints: list[str] = []
    hallazgos = [*_exposiciones(ctx, base, raiz, referencia, endpoints), *_copias(ctx, base, raiz, referencia),
                 *_listados(ctx, base, raiz, referencia), *graphql.buscar(ctx, base, raiz)]
    return hallazgos, _rutas_de_interes(ctx, base, raiz, referencia), endpoints


def _pedir(ctx: Contexto, url: str, limite: int = 200_000, **extra) -> Respuesta | None:
    return ctx.pedir(url, limite=limite, **extra) if ctx.alcance.permite_url(url) else None


def _exposiciones(ctx: Contexto, base: str, raiz: str, referencia: Referencia, endpoints: list[str]) -> Iterator[Hallazgo]:
    puerto = puerto_de(base)
    encontradas: set[str] = set()
    for e in EXPOSICIONES:
        if (e.puertos and puerto not in e.puertos) or e.titulo in encontradas:
            continue
        for ruta in e.rutas:
            r = _pedir(ctx, raiz + ruta)
            if r is None or r.estado != 200 or not r.cuerpo or (r.es_html and not e.html) or referencia.inexistente(r, ruta):
                continue
            if e.patron.search(r.cuerpo) and not referencia.ya_contiene(e.patron):
                encontradas.add(e.titulo)
                if e.tipo == "openapi":
                    endpoints += _de_openapi(ctx, base, r)
                yield _describir(e, base, r)
                break


def _describir(e: Exposicion, base: str, r: Respuesta) -> Hallazgo:
    severidad, evidencia = e.severidad, limpiar(r.texto, 160)
    if e.tipo == "env-expuesto":
        variables = re.findall(r"(?m)^[ \t]*(?:export[ \t]+)?([A-Za-z]\w{2,})[ \t]*=[ \t]*\S", r.texto)
        delicadas = [v for v in variables if _DELICADO.search(v)]
        severidad = "critica" if delicadas else "media"
        evidencia = f"{cuenta(len(variables), 'variable', 'variables')}; delicadas: {', '.join(delicadas[:8]) or 'ninguna evidente'} (valores omitidos)"
    elif severidad in ("critica", "alta") and e.tipo not in ("git-expuesto", "repositorio-expuesto"):
        evidencia = f"{len(r.cuerpo)} bytes con el formato esperado (contenido omitido porque puede incluir secretos)"
    return Hallazgo(e.tipo, e.titulo, severidad, "confirmada", base, url=r.url, evidencia=evidencia, reproducir=orden_curl(r.url),
                    remedio="Impide el acceso público a esa ruta y, si contenía credenciales, cámbialas.")


def _de_openapi(ctx: Contexto, base: str, r: Respuesta) -> list[str]:
    try:
        definicion = json.loads(r.texto)
        prefijo = str(definicion.get("basePath") or "").rstrip("/")
        urls = [f"{base}{prefijo}{ruta}" for ruta in definicion["paths"] if str(ruta).startswith("/")]
    except (ValueError, KeyError, TypeError, AttributeError):
        return []
    return [u for u in urls[:500] if ctx.alcance.permite_url(u)]


def _copias(ctx: Contexto, base: str, raiz: str, referencia: Referencia) -> Iterator[Hallazgo]:
    host = ctx.estado.webs[base]["host"]
    nombres = list(NOMBRES_DE_COPIA)
    if not es_ip(host):
        registrable = dominio_registrable(host)
        nombres += [host, host.split(".")[0], registrable, registrable.split(".")[0]]
    for nombre in dict.fromkeys(nombres):
        for extension, magia in COPIAS.items():
            ruta = f"/{nombre}{extension}"
            r = _pedir(ctx, raiz + ruta, 2048, cabeceras={"Range": "bytes=0-2047", "Accept-Encoding": "identity"})
            if r and r.estado in (200, 206) and not r.es_html and re.search(magia, r.cuerpo) and not referencia.inexistente(r, ruta):
                tamano = r.cabecera("content-range").rpartition("/")[2] or r.cabecera("content-length")
                yield Hallazgo(
                    "copia-expuesta", "Copia de seguridad descargable", "alta", "confirmada", base, url=r.url,
                    descripcion="Solo se han leído los primeros bytes para comprobar el formato; no se ha descargado.",
                    evidencia=f"formato {extension} verificado, {tamano or '?'} bytes", reproducir=orden_curl(r.url, "HEAD").replace("-X HEAD", "-I"),
                    remedio="Borra la copia del servidor web y revisa qué contenía.")
                return


def _listados(ctx: Contexto, base: str, raiz: str, referencia: Referencia) -> Iterator[Hallazgo]:
    carpetas = []
    for ruta in CARPETAS:
        r = _pedir(ctx, raiz + ruta)
        if r and r.estado == 200 and LISTADO.search(r.cuerpo) and not referencia.ya_contiene(LISTADO):
            carpetas.append(r.url)
    if carpetas:
        yield Hallazgo("listado-de-directorio", "El servidor lista el contenido de carpetas", "baja", "confirmada", base, url=carpetas[0],
                       evidencia=", ".join(carpetas), reproducir=orden_curl(carpetas[0]), remedio="Desactiva el listado de directorios.")


def _rutas_de_interes(ctx: Contexto, base: str, raiz: str, referencia: Referencia) -> list[dict]:
    encontradas, firmas = [], set()
    inicio = ctx.pedir(ctx.estado.webs[base]["inicio"])
    if inicio is not None:
        firmas.add(_firma(inicio))
    for palabra in INTERES:
        ruta = f"/{palabra}"
        r = _pedir(ctx, raiz + ruta)
        if r is None or referencia.inexistente(r, ruta):
            continue
        if palabra.endswith("security.txt") and r.estado == 200 and (a_quien := avisar.leer(r.texto)):
            ctx.estado.webs[base]["avisar"] = a_quien
        firma = _firma(r, ruta)  # sin la ruta: muchas la llevan en «?next=»
        if firma not in firmas:  # una misma pantalla de acceso en veinte rutas cuenta una vez
            firmas.add(firma)
            encontradas.append(_ficha(r))
    return encontradas


def _ficha(r: Respuesta) -> dict:
    titulo = leer_pagina(r.texto, r.url).titulo if r.es_html else ""
    return {"url": r.url, "estado": r.estado, "tamano": len(r.cuerpo), "titulo": limpiar(titulo, 100), "destino": r.destino}


# ---- ffuf ------------------------------------------------------------------

def _con_diccionario(ctx: Contexto, bases: list[str]) -> list[str]:
    """A fondo, en todos. Si no, solo en redes privadas: en un laboratorio lo que se busca casi nunca está enlazado, y no se molesta a nadie."""
    if ctx.profundo:
        return bases
    cerca = [base for base in bases if _es_de_dentro(ctx, base)]
    if len(cerca) > SITIOS and _lista(ctx):
        ctx.nota(f"El diccionario de rutas se usó en {SITIOS} sitios de {len(cerca)}; usa --profundo para más.")
    return cerca[:SITIOS]


def _es_de_dentro(ctx: Contexto, base: str) -> bool:
    try:
        return es_privada(ctx.cliente.direcciones(urlsplit(base).hostname or "", puerto_de(base))[0])
    except ErrorPeticion:
        return False


def _lista(ctx: Contexto) -> Path | None:
    lista = Path(ctx.opciones.diccionario) if ctx.opciones.diccionario else DICCIONARIO
    return lista if ctx.opciones.externas and externas.instalada("ffuf") and lista.is_file() else None


def _diccionario_grande(ctx: Contexto, bases: list[str]) -> None:
    if not (lista := _lista(ctx)):
        ctx.nota("No se probó un diccionario grande de rutas: hacen falta ffuf y una lista (SecLists o --diccionario).")
        return
    palabras = [p.strip().lstrip("/") for p in lista.read_text(encoding="utf-8", errors="replace").splitlines() if p.strip() and not p.startswith("#")]
    conocidas = {r["url"] for r in ctx.estado.rutas} | {h.url for h in ctx.estado.hallazgos.values()} | set(ctx.estado.urls)
    servidor = {b: ctx.cliente.servidor(urlsplit(b).hostname or "") for b in bases}
    turnos = {s: threading.Lock() for s in servidor.values()}
    probadas, previstas, cerrojo = dict.fromkeys(bases, 0), dict.fromkeys(bases, len(palabras)), threading.Lock()

    def avanzar(base: str, van: int, de: int) -> None:
        with cerrojo:
            probadas[base], previstas[base] = van, de
            ctx.consola.avance("rutas del diccionario", sum(probadas.values()), sum(previstas.values()))

    def apuntar(rutas: list[dict]) -> None:
        """Según salen: si se corta a medias, lo encontrado se queda."""
        with cerrojo:
            nuevas = [r for r in rutas if r["url"] not in conocidas]
            conocidas.update(r["url"] for r in nuevas)
            ctx.estado.rutas += nuevas

    def recorrer(base: str) -> None:
        with turnos[servidor[base]]:  # los sitios de una misma máquina se reparten su ritmo: de uno en uno
            _por_dentro(ctx, base, palabras, lambda van, de: avanzar(base, van, de), apuntar)

    try:
        for _ in ctx.paralelo(recorrer, bases, 5):
            pass
    except Cancelado:
        for turno in turnos.values():  # lo encontrado se apunta al parar ffuf, y después se guarda todo
            if turno.acquire(timeout=4):
                turno.release()
        raise


class Fin(IntEnum):
    """Cómo acaba una vuelta de ffuf."""
    ENTERA = 0
    A_MEDIAS = 1  # esa carpeta falló; las demás quizá no
    PARAR = 2  # se acabó el tiempo o el sitio pide calma


class Interrumpida(Cancelado):
    """La persona lo ha parado: lleva lo que se había encontrado hasta ahí."""

    def __init__(self, rutas: list[dict]):
        super().__init__()
        self.rutas = rutas


def _por_dentro(ctx: Contexto, base: str, palabras: list[str], avanzar: Callable[[int, int], object], apuntar: Callable[[list[dict]], object]) -> None:
    """El diccionario en la raíz y, después, en cada carpeta que aparece y en las que salgan dentro."""
    limite, raiz, tope = time.monotonic() + SEGUNDOS[ctx.opciones.modo], f"{ruta_autorizada(ctx, base)}/", POR_DENTRO[ctx.opciones.modo]
    carpetas, dentro, copias = _Carpetas(ctx, base, raiz, limite), {}, []
    hecho = vueltas = fallos = a_medias = 0
    carpeta = raiz
    while carpeta:
        def al_avanzar(van: int, hecho: int = hecho, de: int = hecho + len(palabras) * (1 + min(len(carpetas.cola), tope - vueltas))) -> None:
            avanzar(hecho + min(van, len(palabras) - 1), de)
        try:
            rutas, fin = (ffuf(ctx, base, palabras, al_avanzar) if carpeta == raiz
                          else ffuf(ctx, base, palabras, al_avanzar, tiempo=max(1, int(limite - time.monotonic())), carpeta=carpeta))
        except Interrumpida as e:
            apuntar(e.rutas)
            raise
        hecho += len(palabras)
        if carpetas.da_igual_la_caja(rutas):
            rutas, palabras = carpetas.sin_repetir(rutas), list({p.lower(): p for p in sorted(palabras)}.values())
        dentro[carpeta] = _huella(rutas, base, carpeta)
        fallos, a_medias = fallos + 1 if fin else 0, a_medias + bool(fin and carpeta != raiz)
        if any(_se_repite(dentro[carpeta], dentro.get(d)) for d in _de_arriba(carpeta)):
            copias.append(carpeta)
        else:
            apuntar(rutas)
            carpetas.buscar(rutas, carpeta, tantear=not fin)
        if carpeta == raiz and not fin:
            carpetas.enlazadas()
        if fin == Fin.PARAR or fallos == 2 or fin and carpeta == raiz or vueltas == tope or time.monotonic() >= limite:
            break
        carpeta, vueltas = carpetas.siguiente(), vueltas + 1
    avanzar(hecho, hecho)
    if copias:
        ctx.nota(f"{base}: {', '.join(copias[:5])} contesta lo mismo que la carpeta de arriba; no se apuntó ni se siguió por ahí.")
    if sobran := carpetas.sobran() + a_medias:
        ctx.nota(f"{base}: {cuenta(sobran, 'carpeta', 'carpetas')} sin mirar por dentro, o a medias, por el límite de tiempo, de carpetas o de {HONDO} niveles{'' if ctx.profundo else '; usa --profundo para más'}.")


_DE_ADORNO = re.compile(r"(?i)/(?:css|js|img|images|fonts?|icons?|static|assets|media|styles?|scripts?|vendor|node_modules|dist)/")
_NUMERO = re.compile(r"(?i)/(?:\d+|[0-9a-f-]{16,})/")


class _Carpetas:
    """Las que quedan por mirar en un sitio. Van antes las que seguro que lo son; al final, las de adorno y las que no contestan."""
    SEGURA, DUDOSA, DE_ADORNO, MUDA = range(4)

    def __init__(self, ctx: Contexto, base: str, raiz: str, limite: float):
        self.ctx, self.base, self.raiz, self.limite = ctx, base, raiz, limite
        self.cola: list[tuple[int, int, str]] = []
        self.vistas, self.hondas, self.sin_tantear = {raiz}, set(), set()
        self.sin_caja, self.tanteos = False, 0

    def siguiente(self) -> str:
        return heapq.heappop(self.cola)[2] if self.cola else ""

    def sobran(self) -> int:
        return len(self.cola) + len(self.hondas) + len(self.sin_tantear - self.vistas)

    def _nueva(self, carpeta: str) -> bool:
        return (carpeta.lower() if self.sin_caja else carpeta) not in self.vistas and self.ctx.alcance.permite_url(self.base + carpeta) and not es_peligrosa(self.base + carpeta)

    def _poner(self, carpeta: str, clase: int) -> None:
        if not self._nueva(carpeta):
            return
        if _hondura(carpeta, self.raiz) > HONDO:
            self.hondas.add(carpeta)
            return
        self.vistas.add(carpeta.lower() if self.sin_caja else carpeta)
        heapq.heappush(self.cola, (max(clase, self.DE_ADORNO) if _DE_ADORNO.search(carpeta) else clase, len(self.vistas), carpeta))

    def _contesta(self, carpeta: str) -> bool | None:
        """¿Hay algo con la barra puesta? Vale también que mande a quitarla. None si ya no quedan tanteos."""
        if self.tanteos >= TANTEOS or time.monotonic() >= self.limite:
            return None
        self.tanteos += 1
        r = _pedir(self.ctx, self.base + carpeta, 20_000)
        return r is not None and (r.estado < 300 or r.estado in (401, 403) or r.estado < 400 and urlsplit(urljoin(r.url, r.cabecera("location"))).path == carpeta.rstrip("/"))

    def buscar(self, rutas: list[dict], de: str, tantear: bool) -> None:
        """Muchas aplicaciones no redirigen a la barra: con esas hay que preguntar."""
        mudas = []
        for ruta in rutas:
            camino = urlsplit(ruta["url"]).path
            if carpeta := _carpeta_segura(ruta):
                self._poner(carpeta, self.SEGURA)
            elif (ruta["estado"] < 300 or ruta["estado"] in (401, 403)) and "." not in camino.rsplit("/", 1)[-1]:
                mudas.append(f"{camino}/")
        if tantear and _hondura(de, self.raiz) < HONDO:
            for carpeta in filter(self._nueva, mudas):
                self._tantear(carpeta, None)

    def _tantear(self, carpeta: str, si_no: int | None) -> None:
        contesta = self._contesta(carpeta)
        if contesta is None and si_no is None:
            self.sin_tantear.add(carpeta)
        elif contesta or si_no is not None:
            self._poner(carpeta, self.DUDOSA if contesta else si_no)

    def enlazadas(self) -> None:
        """Las que se ven en las direcciones ya conocidas. Las que son el número de algo no cuentan."""
        caminos = {urlsplit(u).path for u in [*self.ctx.estado.urls, *(r["url"] for r in self.ctx.estado.rutas)] if u.startswith(self.base) and base_de(u) == self.base}
        salen = {c for camino in caminos for c in _de_arriba(f"{camino}x") if c.startswith(self.raiz) and not _NUMERO.search(c) and "/." not in c and "//" not in c}
        for carpeta in sorted(salen, key=lambda c: (c.count("/"), c)):
            if _hondura(carpeta, self.raiz) > HONDO:
                self._poner(carpeta, self.DUDOSA)
            elif self._nueva(carpeta):
                self._tantear(carpeta, self.MUDA)

    def da_igual_la_caja(self, rutas: list[dict]) -> bool:
        """En Windows «/Admin» y «/admin» son lo mismo. Se comprueba con una forma que no escribiría nadie."""
        if not self.sin_caja:
            grupos = defaultdict(list)
            for r in rutas:
                grupos[r["url"].lower()].append(r)
            if grupo := next((g for g in grupos.values() if len(g) > 1 and len({r["estado"] for r in g}) == 1), None):
                antes, _, ultimo = urlsplit(grupo[0]["url"]).path.rpartition("/")
                r = _pedir(self.ctx, f"{self.base}{antes}/{ultimo[:1].lower()}{ultimo[1:].upper()}", 20_000)
                if r is not None and r.estado == grupo[0]["estado"]:
                    self.sin_caja, self.vistas = True, {v.lower() for v in self.vistas}
        return self.sin_caja

    @staticmethod
    def sin_repetir(rutas: list[dict]) -> list[dict]:
        return list({r["url"].lower(): r for r in sorted(rutas, key=lambda r: r["url"])}.values())


def _hondura(carpeta: str, raiz: str) -> int:
    return carpeta.count("/") - raiz.count("/")


def _de_arriba(carpeta: str) -> list[str]:
    """«/a/b/» → «/a/», «/»."""
    trozos = carpeta.strip("/").split("/")
    return ["/" + "".join(f"{t}/" for t in trozos[:n]) for n in range(len(trozos) - 1, -1, -1)] if carpeta != "/" else []


def _huella(rutas: list[dict], base: str, carpeta: str) -> set[tuple]:
    """El tamaño de una redirección no cuenta: suele llevar dentro la dirección."""
    return {(r["url"].removeprefix(base + carpeta), r["estado"], 0 if 300 <= r["estado"] < 400 else r.get("tamano", 0)) for r in rutas}


def _se_repite(una: set[tuple], otra: set[tuple] | None) -> bool:
    return bool(otra) and len(una) > 2 and len(una & otra) >= 0.9 * max(len(una), len(otra))


def _carpeta_segura(ruta: dict) -> str:
    """La que acaba en barra, o la que manda a la misma dirección con la barra puesta o a algo de dentro."""
    camino = urlsplit(ruta["url"]).path
    if camino.rstrip("/").rsplit("/", 1)[-1].startswith("."):
        return ""  # dentro de .git o .svn no hay nada que adivinar con un diccionario
    if camino.endswith("/"):
        return camino
    return f"{camino}/" if urlsplit(urljoin(ruta["url"], ruta.get("destino") or "")).path.startswith(f"{camino}/") else ""


def _inventadas(ctx: Contexto, base: str, prefijo: str, final: str = "") -> list[list[str]]:
    """Parejas de rutas que no existen, para ver qué contesta el sitio cuando no hay nada. La primera forma vale por cualquier palabra.

    ffuf sabe calibrarse solo, pero lo hace de golpe y con rutas que pueden estar vetadas.
    """
    parejas = [[f"{prefijo}{inicio}{secrets.token_hex(n)}{final}" for n in (4, 8)] for inicio in ("ojo", "admin", ".htaccess")]
    return [pareja for pareja in parejas if all(ctx.alcance.permite_url(f"{base}/{ruta}") for ruta in pareja)]


def _existentes(resultados: list[dict], parejas: list[list[str]], prefijo: str) -> tuple[list[dict], int]:
    """Los resultados que no se parecen a los de una ruta inventada. Las 404 ya vienen descartadas.

    Si lo inventado existe y cada vez es distinto, ese código no dice nada: se descarta entero y se devuelve cuál es.
    """
    rasgos, por_ruta, iguales, dudoso = ("length", "words", "lines"), {r["input"]["FUZZ"]: r for r in resultados}, set(), 0
    for pareja in parejas:
        una, otra = (por_ruta.pop(ruta, None) for ruta in pareja)
        if una and otra and una["status"] == otra["status"]:
            if rasgo := next((x for x in rasgos if una[x] == otra[x]), None):
                iguales.add((una["status"], rasgo, una[rasgo]))
            elif pareja[0].startswith(f"{prefijo}ojo"):
                dudoso = una["status"]
    return [r for r in por_ruta.values() if r["status"] != dudoso and not any((r["status"], x, r[x]) in iguales for x in rasgos)], dudoso


class _Basta(Exception):
    """Seguir no sirve o molesta: se para ffuf antes de que acabe."""


class _Escucha:
    """Lo que ffuf cuenta mientras trabaja."""

    def __init__(self, parejas: list[list[str]], al_avanzar: Callable[[int], object], con_barra: bool):
        self.resultados: list[dict] = []
        self.van = self.calmas = self.cortes = 0
        self.barra, self.motivo = False, ""
        self._parejas, self._al_avanzar, self._faltan = parejas, al_avanzar, set() if con_barra else {r for p in parejas[:1] for r in p}

    def resultado(self, linea: str) -> None:
        try:
            r = json.loads(linea)
            ruta = r["input"]["FUZZ"] = base64.b64decode(r["input"]["FUZZ"]).decode("utf-8", "replace")
            if r["status"] == 429:
                self.calmas += 1
                return
            self.resultados.append(r)
            if ruta in self._faltan and urlsplit(r["redirectlocation"]).path == f"/{ruta}/":
                self._faltan.discard(ruta)
                self.barra = not self._faltan
        except (ValueError, KeyError, TypeError):
            return

    def avance(self, trozo: str) -> None:
        """ffuf separa con «::» lo que lleva hecho y los errores: llegan en trozos distintos."""
        if va := re.search(r"Progress: \[(\d+)/", trozo):
            self.van = int(va[1])
            self._al_avanzar(self.van)
        elif errores := re.search(r"Errors: (\d+)", trozo):
            self.cortes = int(errores[1])
        if self.motivo:
            return
        if self.barra:
            self.motivo = "barra"
        elif self.calmas >= CALMAS:
            self.motivo = "calma"
        elif self.cortes >= CORTES and self.cortes * 4 >= self.van:
            self.motivo = "cortes"
        if self.motivo:
            raise _Basta


def ffuf(ctx: Contexto, base: str, palabras: list[str], al_avanzar: Callable[[int], object] = lambda _: None, tiempo: int = 0,
         carpeta: str = "") -> tuple[list[dict], int]:
    """Lanza ffuf solo con las palabras que dan rutas permitidas y que no parecen peligrosas. Devuelve lo que hay y cómo acabó.

    Sin `carpeta`, empieza por donde deja el alcance. Si el sitio le pone la barra final a todo, se prueba ya con ella.
    """
    tiempo = tiempo or SEGUNDOS[ctx.opciones.modo]
    prefijo, limite = (carpeta or f"{ruta_autorizada(ctx, base)}/").removeprefix("/"), time.monotonic() + tiempo
    if (salen := _vuelta(ctx, base, prefijo, palabras, al_avanzar, tiempo)) is None:
        con_barra = [p if p.endswith("/") or "." in p.rsplit("/", 1)[-1] else f"{p}/" for p in palabras]
        salen = _vuelta(ctx, base, prefijo, con_barra, al_avanzar, max(1, int(limite - time.monotonic())), "/")
    return salen or ([], Fin.A_MEDIAS)


def _vuelta(ctx: Contexto, base: str, prefijo: str, palabras: list[str], al_avanzar: Callable[[int], object], tiempo: int, final: str = "") -> tuple[list[dict], int] | None:
    """Nada si el sitio manda cualquier ruta a la misma con la barra puesta: así no se ve cuál existe."""
    permitidas = [prefijo + p for p in palabras if ctx.alcance.permite_url(f"{base}/{prefijo}{p}") and not es_peligrosa(f"{base}/{prefijo}{p}")]
    try:
        ip = ctx.cliente.direcciones(urlsplit(base).hostname or "", puerto_de(base))[0]
    except ErrorPeticion:
        return [], Fin.PARAR
    if not permitidas:
        return [], Fin.ENTERA
    inventadas = _inventadas(ctx, base, prefijo, final)
    escucha, donde = _Escucha(inventadas, al_avanzar, bool(final)), f"{base}/{prefijo}"

    def rutas() -> list[dict]:
        hay, dudoso = _existentes(escucha.resultados, inventadas, prefijo)
        if dudoso:
            ctx.nota(f"{donde} contesta {dudoso} a cualquier ruta, y cada vez distinto: ahí no se sabe qué existe y no se apuntó lo que da ese código.")
        if len(hay) > RUTAS_POR_VUELTA:
            ctx.nota(f"{donde}: se apuntaron {RUTAS_POR_VUELTA} rutas de {len(hay)}.")
        return [{"url": f"{base}/{r['input']['FUZZ']}", "estado": r["status"], "tamano": r["length"], "titulo": "", "destino": r.get("redirectlocation", "")} for r in hay[:RUTAS_POR_VUELTA]]

    antes = time.monotonic()
    with tempfile.TemporaryDirectory() as aqui:
        lista = Path(aqui) / "lista.txt"
        lista.write_text("\n".join([*(ruta for pareja in inventadas for ruta in pareja), *permitidas]), encoding="utf-8")
        try:
            ejecucion = ctx.externa(_orden(ctx, base, ip, lista, tiempo), tiempo + 20, escucha.resultado, escucha.avance, b"::")
        except _Basta:
            ejecucion = externas.Salida(0)
        except Cancelado as e:
            raise Interrumpida(rutas()) from e
    if escucha.motivo == "barra":
        return None
    return rutas(), _como_acabo(ctx, donde, escucha, ejecucion, time.monotonic() - antes >= tiempo)


def _orden(ctx: Contexto, base: str, ip: str, lista: Path, tiempo: int) -> list[str]:
    """Se le da la IP ya comprobada, con el nombre en Host y SNI, para que no resuelva por su cuenta."""
    partes, ritmo = urlsplit(base), ctx.opciones.ritmo
    orden = ["ffuf", "-u", f"{direccion_base(partes.scheme, ip, puerto_de(base))}/FUZZ", "-H", f"Host: {partes.netloc}", "-w", str(lista),
             *(["-rate", str(int(ritmo)), "-t", str(max(10, min(40, int(ritmo / 5))))] if ritmo >= 1 else ["-p", f"{1 / ritmo:g}", "-t", "1"]),  # «-rate» solo entiende enteros
             "-mc", "all", "-fc", "404", "-timeout", str(int(ctx.cliente.tiempo)), "-maxtime", str(tiempo), "-noninteractive", "-json"]
    for nombre, valor in ctx.cliente.cabeceras.items():
        if nombre.lower() != "accept-encoding":
            orden += ["-H", f"{nombre}: {valor}"]
    if partes.scheme == "https":
        orden += ["-sni", partes.hostname or ""]
    if ctx.opciones.proxy:
        orden += ["-x", ctx.opciones.proxy]
    return orden


def _como_acabo(ctx: Contexto, donde: str, escucha: _Escucha, ejecucion: externas.Salida, sin_tiempo: bool) -> Fin:
    """Lo que no se llegó a mirar se confiesa: si no, parecería que no hay nada."""
    if escucha.calmas:
        ctx.nota(f"{donde} contestó «demasiadas peticiones» (429) al diccionario; lo que falte por ver, repítelo con un --ritmo más bajo.")
        if escucha.motivo:
            return Fin.PARAR
    if escucha.cortes:
        ctx.nota(f"{donde}: {cuenta(escucha.cortes, 'ruta del diccionario', 'rutas del diccionario')} sin respuesta{'; no se siguió ahí' if escucha.motivo else ''}.")
        if escucha.motivo:
            return Fin.A_MEDIAS
    if ejecucion.agotada or sin_tiempo:  # al llegar a «-maxtime» ffuf acaba él solo, y como si nada
        ctx.nota(f"{donde}: ffuf agotó su tiempo sin acabar el diccionario.")
        return Fin.PARAR
    if ejecucion.codigo:
        ctx.registro.error("ffuf falló en %s: %s", donde, limpiar(ejecucion.error[-500:], 500))
        ctx.nota(f"{donde}: ffuf falló y el diccionario se quedó sin probar. El motivo está en registro.log.")
        return Fin.A_MEDIAS
    return Fin.ENTERA
