"""Pruebas que cambian cosas: subir un fichero y ver qué hace el servidor con él.

Solo si se pide y solo en redes privadas, que es donde están los laboratorios. Lo que se sube no hace
nada: multiplica dos números, y si sale el resultado es que el servidor lo ha ejecutado. Lo que se
puede borrar se borra, y lo que no, queda apuntado.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

from ..analisis.galletas import leer
from ..analisis.html import leer_pagina
from ..analisis.parametros import es_peligrosa
from ..analisis.puntos import de_formulario
from ..modelo import Hallazgo, cuenta, limpiar, orden_curl, para_subir
from ..motor import Contexto
from ..red import Respuesta
from .comun import base_de, webs_principales

FORMULARIOS = {"normal": 15, "profundo": 100}
CARPETAS_CON_PUT = 8
DONDE = "uploads/ upload/ files/ file/ images/ img/ media/ assets/uploads/ static/uploads/ static/ public/uploads/ data/uploads/ storage/ tmp/ avatars/ attachments/ documents/ subidas/ imagenes/ archivos/".split()
_CON_PUT = "webdav/ dav/ uploads/ upload/ files/".split()
_IMAGEN = b"GIF89a;\n"
_GUION = {"php": "<?php echo {a}*{b};?>", "asp": "<% Response.Write({a}*{b}) %>", "aspx": "<%@ Page Language=\"C#\" %><%= {a}*{b} %>", "jsp": "<%= {a}*{b} %>"}
_LENGUAJES = (("aspx", "ASP.NET"), ("asp", "Microsoft IIS"), ("jsp", "Java"), ("jsp", "Tomcat"), ("php", "PHP"))
_REFERENCIA = "https://portswigger.net/web-security/file-upload"
_GRAVE = "El servidor ejecuta lo que se le sube, así que quien suba un programa se queda con él."
_REMEDIO = "Acepta solo los tipos que hagan falta mirando el contenido, cámbiales el nombre y guárdalos donde el servidor no ejecute nada."


@dataclass(frozen=True)
class Prueba:
    nombre: str
    tipo: str
    datos: bytes
    resultado: str  # lo que sale si alguien la ejecuta


def ejecutar(ctx: Contexto) -> str:
    if not ctx.opciones.tocar:
        return "no se ha pedido: no se ha cambiado nada"
    antes, todos = len(ctx.estado.hallazgos), webs_principales(ctx)
    se_puede = [b for b in todos if ctx.se_toca(ctx.estado.webs[b].get("ip", ""))]
    if fuera := len(todos) - len(se_puede):
        ctx.nota(f"En {cuenta(fuera, 'sitio', 'sitios')} no se hicieron pruebas que cambian cosas: {'está' if fuera == 1 else 'están'} en internet, y solo se hacen en redes privadas.")
    for _ in ctx.paralelo(lambda b: _con_put(ctx, b), se_puede, 4, "subir ficheros sin formulario"):
        pass
    subidos = subir(ctx, [f for f in ctx.estado.formularios if base_de(f["accion"]) in se_puede])
    return f"{cuenta(subidos, 'formulario', 'formularios')} con ficheros y {cuenta(len(se_puede), 'sitio', 'sitios')}, {cuenta(len(ctx.estado.hallazgos) - antes, 'hallazgo', 'hallazgos')}"


# ---- formularios -----------------------------------------------------------

def subir(ctx: Contexto, formularios: list[dict]) -> int:
    """Prueba los que piden un fichero. Devuelve cuántos."""
    buenos = {}
    for f in formularios:
        if f["fichero"] and not f["clave"] and f["metodo"] == "POST" and not es_peligrosa(f["accion"]) and ctx.alcance.permite_url(f["accion"]) and ctx.se_toca(ctx.estado.webs.get(base_de(f["accion"]), {}).get("ip", "")):
            buenos.setdefault((f["accion"], tuple(c["nombre"] for c in f["campos"])), f)
    elegidos, tope = list(buenos.values()), FORMULARIOS.get(ctx.opciones.modo, 15)
    if len(elegidos) > tope:
        ctx.nota(f"Se probó a subir ficheros en {tope} formularios de {len(elegidos)}.")
    for _, h in ctx.paralelo(lambda f: _probar_formulario(ctx, f), elegidos[:tope], 3, "subir ficheros"):
        if h:
            ctx.hallazgo(h)
    return min(tope, len(elegidos))


def _probar_formulario(ctx: Contexto, f: dict) -> Hallazgo | None:
    campo = next(c["nombre"] for c in f["campos"] if c["tipo"] == "file")
    apunte = {"pagina": f["pagina"], "accion": f["accion"], "envios": 0, "textos": []}
    base, a_la_vista = base_de(f["accion"]), None
    for prueba in _pruebas(ctx.estado.webs.get(base, {})):
        r = _mandar(ctx, f, campo, prueba, apunte)
        if r is None or not (donde := _buscar(ctx, f, prueba, r)):
            continue
        if prueba.resultado in donde.texto and prueba.datos.split(_IMAGEN)[-1] not in donde.cuerpo:
            return _hallazgo(base, f, campo, prueba, donde, "critica", "Se puede subir un programa y el servidor lo ejecuta", _GRAVE, f"el fichero subido multiplicó dos números: salió {prueba.resultado}")
        if donde.es_html and prueba.datos.split(_IMAGEN)[-1] in donde.cuerpo:
            a_la_vista = a_la_vista or (prueba, donde)
    if not a_la_vista:
        return None
    return _hallazgo(base, f, campo, *a_la_vista, "media", "Se puede subir una página y queda a la vista", "No llega a ejecutarse en el servidor, pero sí en el navegador de quien la abra, como si fuera del propio sitio.", "el fichero subido se abre como una página más")


def _hallazgo(base: str, f: dict, campo: str, prueba: Prueba, donde: Respuesta, severidad: str, titulo: str, descripcion: str, evidencia: str) -> Hallazgo:
    return Hallazgo(
        "subida-sin-control", titulo, severidad, "confirmada", base, url=f["accion"], parametro=campo, descripcion=descripcion, remedio=_REMEDIO, referencias=[_REFERENCIA],
        evidencia=f"{evidencia}. Está en {limpiar(donde.url, 300)}, y se subió como «{prueba.nombre}», de tipo {prueba.tipo}",
        reproducir=para_subir(f["pagina"], prueba.nombre, prueba.datos.decode(), orden_curl(donde.url)))


def _pruebas(web: dict) -> list[Prueba]:
    """Lo mismo, disfrazado de las formas que más filtros se saltan; y una página, por si no ejecuta nada."""
    tecnologias = " ".join(web.get("tecnologias", {}))
    lenguajes = list(dict.fromkeys(l for l, t in _LENGUAJES if t in tecnologias)) or ["php"]
    pruebas = []

    def una(final: str, tipo: str, guion: str, antes: bytes = b"") -> None:
        a, b = secrets.randbelow(9_000) + 1_000, secrets.randbelow(9_000) + 1_000
        pruebas.append(Prueba(f"ojo{secrets.token_hex(4)}{final}", tipo, antes + guion.format(a=a, b=b).encode(), str(a * b)))
    for l in lenguajes:
        una(f".{l}", "application/octet-stream", _GUION[l])
        una(f".{l}", "image/gif", _GUION[l], _IMAGEN)
        if l == "php":
            for final in (".phtml", ".php5", ".phar", ".pHp", ".gif.php", ".php.gif"):
                una(final, "image/gif", _GUION[l], _IMAGEN)
        elif l == "aspx":
            una(".ashx", "image/gif", _GUION[l], _IMAGEN)
        elif l == "jsp":
            una(".jspx", "image/gif", _GUION[l], _IMAGEN)
    una(".html", "text/html", "<p>ojo {a} por {b}</p>")
    una(".html", "image/gif", "<p>ojo {a} por {b}</p>", _IMAGEN)
    return pruebas


def _mandar(ctx: Contexto, f: dict, campo: str, prueba: Prueba, apunte: dict) -> Respuesta | None:
    """Con las fichas ocultas y las cookies recién cogidas: muchas valen una sola vez."""
    pagina, campos, galletas = ctx.pedir(f["pagina"], seguir=True), f["campos"], ""
    if pagina is not None and pagina.es_html:
        nombres = {c["nombre"] for c in f["campos"]}
        campos = next((n["campos"] for n in leer_pagina(pagina.texto, pagina.url).formularios if n["fichero"] and nombres <= {c["nombre"] for c in n["campos"]}), campos)
        galletas = "; ".join(f"{g.nombre}={g.valor}" for g in leer(pagina.todas("set-cookie")) if not g.borra)
    otros = de_formulario({**f, "fichero": False, "campos": [c for c in campos if c["tipo"] != "file"]})
    raya, cuerpo = f"----ojo{secrets.token_hex(12)}", b""
    for nombre, valor in (otros.parametros if otros else ()):
        cuerpo += f'--{raya}\r\nContent-Disposition: form-data; name="{_entre_comillas(nombre)}"\r\n\r\n{valor}\r\n'.encode()
    cuerpo += f'--{raya}\r\nContent-Disposition: form-data; name="{_entre_comillas(campo)}"; filename="{prueba.nombre}"\r\nContent-Type: {prueba.tipo}\r\n\r\n'.encode() + prueba.datos + f"\r\n--{raya}--\r\n".encode()
    if not apunte["envios"]:
        ctx.estado.dejado.append(apunte)
    apunte["envios"] += 1
    apunte["textos"].append(prueba.nombre)
    unidas = "; ".join(filter(None, (ctx.cliente.cabeceras.get("Cookie"), galletas)))
    return ctx.pedir(f["accion"], metodo="POST", cuerpo=cuerpo, cabeceras={"Content-Type": f"multipart/form-data; boundary={raya}", **({"Cookie": unidas} if unidas else {})}, seguir=False)


def _entre_comillas(nombre: str) -> str:
    return re.sub(r'[\r\n"]', "_", nombre)


def _buscar(ctx: Contexto, f: dict, prueba: Prueba, r: Respuesta) -> Respuesta | None:
    """Dónde ha quedado: en lo que enlace la respuesta o, si no lo dice, en las carpetas de siempre."""
    final, base = prueba.nombre[prueba.nombre.index("."):], base_de(f["accion"])
    dichas = [urljoin(r.url, r.destino)] if r.destino else []
    respuesta = r
    if r.destino and ctx.alcance.permite_url(dichas[0]) and (otra := ctx.pedir(dichas[0])) is not None:
        respuesta = otra
    enlazadas = [urljoin(respuesta.url, m[1] or m[2]) for m in re.finditer(rf"""["'(=\s>]((?:https?://|\.{{0,2}}/)?[\w./%~-]*{re.escape(prueba.nombre)})|["'(=]((?:https?://|\.{{0,2}}/)?[\w./%~-]+{re.escape(final)})""", respuesta.texto)]
    conocidas = {urljoin(u, ".") for u in ctx.estado.urls if base_de(u) == base and re.search(r"(?i)upload|subid|files?/|media|images?/|img|avatar|attach|archivo|document", urlsplit(u).path)}
    raices = dict.fromkeys((urljoin(f["accion"], "."), f"{base}/"))
    probables = [f"{carpeta}{prueba.nombre}" for carpeta in [*sorted(conocidas, key=len)[:10], *raices, *(f"{raiz}{d}" for raiz in raices for d in DONDE)]]
    for url in dict.fromkeys([*enlazadas, *(probables if r.estado < 400 else ())]):
        if base_de(url) != base or not ctx.alcance.permite_url(url):
            continue
        visto = ctx.pedir(url)
        if visto is not None and visto.estado == 200 and (prueba.resultado in visto.texto or prueba.datos.split(_IMAGEN)[-1] in visto.cuerpo):
            return visto
    return None


# ---- PUT -------------------------------------------------------------------

def _con_put(ctx: Contexto, base: str) -> None:
    vistas = sorted({urljoin(u, ".") for u in ctx.estado.urls if base_de(u) == base}, key=len)
    for carpeta in list(dict.fromkeys([f"{base}/", *(f"{base}/{d}" for d in _CON_PUT), *vistas]))[:CARPETAS_CON_PUT + len(_CON_PUT)]:
        texto = Prueba(f"ojo{secrets.token_hex(4)}.txt", "text/plain", secrets.token_hex(12).encode(), "")
        if not ctx.alcance.permite_url(carpeta) or not _poner(ctx, carpeta, texto):
            continue
        ejecuta = next((p for p in _pruebas(ctx.estado.webs[base]) if not p.nombre.endswith(".html") and (r := _poner(ctx, carpeta, p)) is not None and p.resultado in r.texto and p.datos.split(_IMAGEN)[-1] not in r.cuerpo), None)
        ctx.hallazgo(Hallazgo(
            "subida-put", "Cualquiera puede dejar programas y el servidor los ejecuta" if ejecuta else "Cualquiera puede dejar ficheros con PUT", "critica" if ejecuta else "alta", "confirmada", base, url=carpeta,
            descripcion=_GRAVE if ejecuta else "No hace falta cuenta. Se pueden cambiar las páginas del sitio o dejar en él lo que se quiera.",
            evidencia=f"el fichero subido multiplicó dos números: salió {ejecuta.resultado}" if ejecuta else "un fichero de texto se subió y se leyó después, igual que se mandó",
            reproducir=orden_curl(f"{carpeta}{(ejecuta or texto).nombre}", "PUT", cuerpo=(ejecuta or texto).datos.decode()), remedio="Quita el permiso de escritura (WebDAV, PUT) o pide una cuenta.", referencias=["https://owasp.org/www-project-web-security-testing-guide/"]))
        return


def _poner(ctx: Contexto, carpeta: str, p: Prueba) -> Respuesta | None:
    """Lo sube, lo lee y lo borra. Lo que se ve al leerlo, si de verdad estaba."""
    url = f"{carpeta}{p.nombre}"
    r = ctx.pedir(url, metodo="PUT", cuerpo=p.datos, cabeceras={"Content-Type": p.tipo})
    if r is None or r.estado not in (200, 201, 204):
        return None
    visto = ctx.pedir(url)
    esta = visto is not None and visto.estado == 200 and (p.datos in visto.cuerpo or bool(p.resultado) and p.resultado in visto.texto)
    ctx.pedir(url, metodo="DELETE")
    if esta and (sigue := ctx.pedir(url)) is not None and sigue.estado == 200:
        dejar(ctx, carpeta, url)
    return visto if esta else None


def dejar(ctx: Contexto, donde: str, que: str) -> None:
    """Algo que se ha subido y no se ha podido borrar."""
    apunte = next((d for d in ctx.estado.dejado if d["accion"] == donde), None)
    if apunte is None:
        ctx.estado.dejado.append(apunte := {"pagina": donde, "accion": donde, "envios": 0, "textos": []})
    apunte["envios"] += 1
    apunte["textos"].append(que)
