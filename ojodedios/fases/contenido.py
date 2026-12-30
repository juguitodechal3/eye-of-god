"""Ficheros, consolas y rutas que no están enlazados pero contestan."""

from __future__ import annotations

import json
import re
import secrets
import tempfile
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .. import externas
from ..alcance import dominio_registrable, es_ip
from ..analisis import avisar
from ..analisis.html import leer_pagina
from ..analisis.parametros import es_peligrosa
from ..analisis.web import huella_cuerpo
from ..firmas.exposiciones import CARPETAS, COPIAS, EXPOSICIONES, INTERES, LISTADO, Exposicion
from ..modelo import Hallazgo, cuenta, limpiar, orden_curl
from ..motor import Contexto
from ..red import ErrorPeticion, Respuesta
from . import graphql
from .comun import direccion_base, puerto_de, ruta_autorizada, webs_principales
from .graphql import RUTAS_GRAPHQL

DICCIONARIO = Path("/usr/share/seclists/Discovery/Web-Content/common.txt")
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
    if ctx.profundo:
        _diccionario_grande(ctx, bases)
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
    elif severidad in ("critica", "alta") and e.tipo not in ("git-expuesto", "repositorio-expuesto", "volcado-de-memoria"):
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

def _diccionario_grande(ctx: Contexto, bases: list[str]) -> None:
    lista = Path(ctx.opciones.diccionario) if ctx.opciones.diccionario else DICCIONARIO
    if not ctx.opciones.externas or not externas.instalada("ffuf") or not lista.is_file():
        ctx.nota("No se probó un diccionario grande de rutas: hacen falta ffuf y una lista (SecLists o --diccionario).")
        return
    palabras = [p.strip().lstrip("/") for p in lista.read_text(encoding="utf-8", errors="replace").splitlines() if p.strip() and not p.startswith("#")]
    conocidas = {r["url"] for r in ctx.estado.rutas} | {h.url for h in ctx.estado.hallazgos.values()} | set(ctx.estado.urls)
    servidor = {b: ctx.cliente.servidor(urlsplit(b).hostname or "") for b in bases}
    turnos = {s: threading.Lock() for s in servidor.values()}
    probadas = dict.fromkeys(bases, 0)

    def avanzar(base: str, van: int) -> None:
        probadas[base] = min(van, len(palabras))
        ctx.consola.avance("rutas del diccionario", sum(probadas.values()), len(palabras) * len(bases))

    def recorrer(base: str) -> tuple[list[dict], bool]:
        with turnos[servidor[base]]:  # los sitios de una misma máquina se reparten su ritmo: de uno en uno
            return ffuf(ctx, base, palabras, lambda van: avanzar(base, van))

    for base, (rutas, agotado) in ctx.paralelo(recorrer, bases, 5):
        avanzar(base, len(palabras))
        if agotado:
            ctx.nota(f"{base}: ffuf agotó su tiempo sin acabar el diccionario.")
        nuevas = [r for r in rutas if r["url"] not in conocidas]
        conocidas |= {r["url"] for r in nuevas}
        ctx.estado.rutas += nuevas


def _inventadas(ctx: Contexto, base: str, prefijo: str) -> list[list[str]]:
    """Parejas de rutas que no existen, para ver qué contesta el sitio cuando no hay nada.

    ffuf sabe calibrarse solo, pero lo hace de golpe y con rutas que pueden estar vetadas.
    """
    parejas = [[f"{prefijo}{inicio}{secrets.token_hex(n)}" for n in (4, 8)] for inicio in ("ojo", "admin", ".htaccess")]
    return [pareja for pareja in parejas if all(ctx.alcance.permite_url(f"{base}/{ruta}") for ruta in pareja)]


def _existentes(resultados: list[dict], parejas: list[list[str]]) -> list[dict]:
    """Los resultados que no se parecen a los de una ruta inventada. Las 404 ya vienen descartadas."""
    rasgos, por_ruta, iguales = ("length", "words", "lines"), {r["input"]["FUZZ"]: r for r in resultados}, set()
    for pareja in parejas:
        una, otra = (por_ruta.pop(ruta, None) for ruta in pareja)
        if una and otra and una["status"] == otra["status"] and (rasgo := next((x for x in rasgos if una[x] == otra[x]), None)):
            iguales.add((una["status"], rasgo, una[rasgo]))
    return [r for r in por_ruta.values() if not any((r["status"], x, r[x]) in iguales for x in rasgos)]


def ffuf(ctx: Contexto, base: str, palabras: list[str], al_avanzar: Callable[[int], object] = lambda _: None, tiempo: int = 1800) -> tuple[list[dict], bool]:
    """Lanza ffuf solo con las palabras que dan rutas permitidas y que no parecen peligrosas.

    Se le da la IP ya comprobada, con el nombre en Host y SNI, para que no resuelva por su cuenta.
    """
    prefijo = f"{ruta_autorizada(ctx, base)}/".removeprefix("/")
    permitidas = [prefijo + p for p in palabras if ctx.alcance.permite_url(f"{base}/{prefijo}{p}") and not es_peligrosa(f"{base}/{prefijo}{p}")]
    partes, puerto = urlsplit(base), puerto_de(base)
    try:
        ip = ctx.cliente.direcciones(partes.hostname or "", puerto)[0]
    except ErrorPeticion:
        return [], False
    if not permitidas:
        return [], False
    ritmo, inventadas = ctx.opciones.ritmo, _inventadas(ctx, base, prefijo)
    with tempfile.TemporaryDirectory() as carpeta:
        lista, salida = Path(carpeta) / "lista.txt", Path(carpeta) / "salida.json"
        lista.write_text("\n".join([*(ruta for pareja in inventadas for ruta in pareja), *permitidas]), encoding="utf-8")
        orden = ["ffuf", "-u", f"{direccion_base(partes.scheme, ip, puerto)}/FUZZ", "-H", f"Host: {partes.netloc}", "-w", str(lista),
                 *(["-rate", str(int(ritmo)), "-t", "10"] if ritmo >= 1 else ["-p", f"{1 / ritmo:g}", "-t", "1"]),  # «-rate» solo entiende enteros
                 "-mc", "all", "-fc", "404,429", "-maxtime", str(tiempo), "-noninteractive", "-of", "json", "-o", str(salida)]
        for nombre, valor in ctx.cliente.cabeceras.items():
            if nombre.lower() != "accept-encoding":
                orden += ["-H", f"{nombre}: {valor}"]
        if partes.scheme == "https":
            orden += ["-sni", partes.hostname or ""]
        if ctx.opciones.proxy:
            orden += ["-x", ctx.opciones.proxy]
        def leer(trozo: str) -> None:
            if va := re.search(r"Progress: \[(\d+)/", trozo):
                al_avanzar(int(va[1]))
        ejecucion = ctx.externa(orden, tiempo + 60, None, leer, b"::")
        try:
            resultados = _existentes(json.loads(salida.read_text(encoding="utf-8"))["results"], inventadas)
        except (OSError, ValueError, KeyError):
            ctx.registro.error("ffuf no dejó resultados para %s: %s", base, limpiar(ejecucion.error[-500:], 500))
            return [], ejecucion.agotada
    return [{"url": f"{base}/{r['input']['FUZZ']}", "estado": r["status"], "tamano": r["length"], "titulo": "", "destino": r.get("redirectlocation", "")}
            for r in resultados][:500], ejecucion.agotada
