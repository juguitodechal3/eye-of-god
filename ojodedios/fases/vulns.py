"""Comprobaciones activas que demuestran un fallo sin aprovecharlo.

Solo se usan peticiones GET, valores inofensivos y dominios «.example», que
están reservados y nunca llevan a ningún sitio.
"""

from __future__ import annotations

import html
import random
import re
import secrets
from collections.abc import Iterable, Iterator
from urllib.parse import quote, unquote, urlsplit

from ..alcance import SUFIJOS_COMPARTIDOS, dominio_registrable, es_interno, es_ip, normalizar_host
from ..analisis.parametros import clasificar, es_peligrosa, forma
from ..analisis.puntos import Punto, de_rutas
from ..firmas.toma import REFERENCIA, servicio_de
from ..modelo import Hallazgo, cuenta, limpiar, orden_curl
from ..motor import Contexto
from ..red import REDIRECCIONES, Respuesta
from . import cache, envios, navegador
from .comun import base_de, ruta_autorizada, webs_principales
from .dns import no_existe

URLS_POR_SITIO = {"normal": 60, "profundo": 300}
RUTAS_POR_SITIO = {"normal": 15, "profundo": 80}
ERRORES_SQL = re.compile(
    r"you have an error in your sql syntax|warning.{0,40}\bmysqli?_|unclosed quotation mark after the character string|quoted string not properly terminated"
    r"|\bORA-\d{5}\b|pg_query\(\)|PostgreSQL.{0,40}ERROR|unterminated quoted string|syntax error at or near|SQLITE_ERROR|sqlite3\.OperationalError"
    r"|System\.Data\.SqlClient|Microsoft OLE DB Provider|ODBC SQL Server Driver|SQLSTATE\[\w+\]|MariaDB server version for the right syntax|valid MySQL result", re.I)
PASSWD = re.compile(r"root:[^:\n]*:0:0:[^\n]*")
WIN_INI = re.compile(r"\[(?:fonts|extensions|mci extensions)\]", re.I)
URLS_CORS = 12
LECTURAS = (("../../../../../../../../etc/passwd", PASSWD), ("/etc/passwd", PASSWD), ("....//....//....//....//....//....//etc/passwd", PASSWD),
            ("..\\..\\..\\..\\..\\..\\windows\\win.ini", WIN_INI))


def ejecutar(ctx: Contexto) -> str:
    antes = len(ctx.estado.hallazgos)
    _toma_por_contenido(ctx)
    principales = webs_principales(ctx)
    for comprobacion, titulo in ((_cors, "CORS"), (cache.envenenable, "cachés"), (_guiones_sin_dueno, "código de fuera")):
        for _, hallazgos in ctx.paralelo(lambda b, c=comprobacion: list(c(ctx, b)), principales, titulo=titulo):
            for h in hallazgos or ():
                ctx.hallazgo(h)
    puntos = elegir_puntos(ctx)
    probados = probar(ctx, puntos)
    probar(ctx, [_que_no_esta(ctx, b) for b in principales])
    hallazgos = cuenta(len(ctx.estado.hallazgos) - antes, "hallazgo", "hallazgos")
    return f"{cuenta(probados, 'parámetro probado', 'parámetros probados')} en {cuenta(len(puntos), 'URL', 'URLs')}, {hallazgos}"


def probar(ctx: Contexto, puntos: list[Punto]) -> int:
    """Cuántos parámetros ha probado."""
    probados, xss = 0, []
    for punto, hallazgos in ctx.paralelo(lambda p: list(probar_punto(ctx, p)), puntos, titulo="probando parámetros"):
        probados += len(punto.parametros)
        xss += [(punto, h) for h in hallazgos if h.tipo == "xss-reflejado"]
        for h in hallazgos:
            if h.tipo != "xss-reflejado":
                ctx.hallazgo(h)
    navegador.confirmar(ctx, xss)
    for _, h in xss:
        ctx.hallazgo(h)
    for h in envios.guardados(ctx, [p for p in puntos if p.metodo == "POST"]):
        ctx.hallazgo(h)
    return probados


def elegir_puntos(ctx: Contexto, urls: Iterable[str] | None = None, formularios: list[dict] | None = None) -> list[Punto]:
    """Uno por forma, primero los de parámetros más prometedores. Sin decir cuáles, los de todo lo visto."""
    principales = set(webs_principales(ctx))
    propias = [u for u in (ctx.estado.urls if urls is None else urls) if base_de(u) in principales]
    por_forma: dict[str, Punto] = {}
    for url in propias:
        if urlsplit(url).query and not es_peligrosa(url) and "${" not in url:
            por_forma.setdefault(forma(url), Punto(url))

    def interes(punto: Punto) -> int:
        return sum(len(clasificar(n, v)) for n, v in punto.parametros)
    en_la_direccion = sorted(por_forma.values(), key=lambda p: (-interes(p), p.url))
    return [*_hasta(ctx, en_la_direccion, URLS_POR_SITIO, ("URL con parámetros", "URLs con parámetros")), *_hasta(ctx, de_rutas(propias), RUTAS_POR_SITIO, ("dato que va en la ruta", "datos que van en la ruta")), *envios.puntos(ctx, formularios)]


def _hasta(ctx: Contexto, puntos: list[Punto], topes: dict[str, int], de_que: tuple[str, str]) -> list[Punto]:
    """Los primeros de cada sitio. Lo que se queda fuera, se dice."""
    tope, por_sitio = topes.get(ctx.opciones.modo, topes["normal"]), {}
    elegidos = []
    for punto in puntos:
        base = base_de(punto.url)
        por_sitio[base] = por_sitio.get(base, 0) + 1
        if por_sitio[base] <= tope:
            elegidos.append(punto)
    if omitidos := len(puntos) - len(elegidos):
        ctx.nota(f"Sin probar {cuenta(omitidos, *de_que)} por el límite de {tope} por sitio.")
    return elegidos


def _que_no_esta(ctx: Contexto, base: str) -> Punto:
    """Una página que no existe: hay sitios que, al decirlo, repiten la dirección sin escaparla."""
    ruta = f"{ruta_autorizada(ctx, base)}/ojo{secrets.token_hex(4)}"
    return Punto(base + ruta, trozo=ruta.count("/"))


# ---- por sitio -------------------------------------------------------------

def _toma_por_contenido(ctx: Contexto) -> None:
    for base, w in list(ctx.estado.webs.items()):
        cadena = ctx.estado.subdominios.get(w["host"], {}).get("cname") or []
        servicio = next((s for c in cadena if (s := servicio_de(c)) and s.huella), None)
        r = ctx.pedir(w["inicio"]) if servicio else None
        if r and servicio.huella in r.texto:
            ctx.hallazgo(Hallazgo(
                "toma-de-subdominio", "Posible toma de control de subdominio", "alta", "revisar" if servicio.dudoso else "probable", w["host"],
                descripcion=f"El nombre apunta a {servicio.nombre}, que dice que nadie lo está usando. Quien lo reclame controlará el subdominio.",
                evidencia=f"{w['host']} → {' → '.join(cadena)}; la página dice «{limpiar(servicio.huella, 80)}»", reproducir=orden_curl(w["inicio"]),
                remedio="Borra el registro CNAME o vuelve a crear el recurso.", referencias=[REFERENCIA]))


def _cors(ctx: Contexto, base: str) -> Iterator[Hallazgo]:
    host = ctx.estado.webs[base]["host"]
    marca = f"ojo{secrets.token_hex(4)}"
    origenes = [f"https://{marca}.example", "null"]
    if not es_ip(host):
        origenes += [f"https://{host}.{marca}.example", f"https://{marca}{dominio_registrable(host)}"]
    con_datos = ctx.estado.webs[base].get("datos", [])
    de_api = [u for u in ctx.estado.urls if u.startswith(base + "/") and re.search(r"/api|/v\d+/|\.json|graphql|/rest/", u) and not es_peligrosa(u) and "${" not in u]
    por_forma: dict[str, str] = {}
    for url in [*con_datos, *de_api]:
        por_forma.setdefault(forma(url), url)
    for url in [ctx.estado.webs[base]["inicio"], *list(por_forma.values())[:URLS_CORS]]:
        for origen in origenes:
            r = ctx.pedir(url, cabeceras={"Origin": origen})
            if r is None:
                break
            if r.cabecera("access-control-allow-origin") == origen and r.cabecera("access-control-allow-credentials").lower() == "true":
                yield Hallazgo(
                    "cors", "CORS confía en cualquier origen y admite credenciales", "alta", "probable", base, url=url,
                    descripcion="Otra web podría leer esta respuesta con la sesión de la víctima. El impacto depende de que devuelva datos privados.",
                    evidencia=f"Origin: {origen} → Access-Control-Allow-Origin: {origen}; Access-Control-Allow-Credentials: true",
                    reproducir=orden_curl(url, cabeceras={"Origin": origen}), remedio="Compara el origen con una lista cerrada de dominios.",
                    referencias=["https://portswigger.net/web-security/cors"])
                return


def _guiones_sin_dueno(ctx: Contexto, base: str) -> Iterator[Hallazgo]:
    """Código que se carga de un dominio que nadie tiene. Solo se le pregunta al DNS."""
    por_dominio: dict[str, tuple[str, str]] = {}
    for host, pagina in sorted(ctx.estado.webs[base].get("ajenos", {}).items()):
        if (nombre := normalizar_host(host)) and not es_ip(nombre) and not es_interno(nombre):
            por_dominio.setdefault(dominio_registrable(nombre), (nombre, pagina))
    for dominio, (host, pagina) in por_dominio.items():
        final = dominio.partition(".")[2]
        if final in SUFIJOS_COMPARTIDOS or no_existe(ctx, final) or not no_existe(ctx, dominio):
            continue  # si ni «com» existe, ese DNS no sirve para saberlo
        yield Hallazgo(
            "guion-sin-dueno", "La página carga código de un dominio que no es de nadie", "alta", "probable", base, url=pagina, parametro=dominio,
            descripcion=f"El DNS dice que {dominio} no existe. Si está libre, quien lo compre decide qué código se ejecuta en esta página, con la sesión de cada visitante. Mira en un registrador si se puede comprar; no hace falta comprarlo para avisar.",
            evidencia=f"carga un script de {host}, y {dominio} da NXDOMAIN", reproducir=f"dig {dominio} NS", remedio="Quita ese script, o sírvelo desde tu propio sitio.", referencias=[REFERENCIA])


# ---- por parámetro ---------------------------------------------------------

def probar_punto(ctx: Contexto, punto: Punto) -> Iterator[Hallazgo]:
    normal = punto.pedir(ctx)
    if normal is None or normal.estado == 429 or (normal.estado in (404, 410) and not punto.trozo):
        return
    vistos = set()
    for nombre, valor in punto.parametros:
        if nombre not in vistos:
            vistos.add(nombre)
            yield from _probar_parametro(ctx, punto, nombre, valor, normal)


def _probar_parametro(ctx: Contexto, punto: Punto, nombre: str, valor: str, normal: Respuesta) -> Iterator[Hallazgo]:
    clases = clasificar(nombre, valor)
    marca = f"ojo{secrets.token_hex(4)}"

    def enviar(contenido: str, codificado: bool = False) -> tuple[Punto, Respuesta | None]:
        prueba = punto.con(nombre, contenido if codificado else quote(contenido, safe=""))
        return prueba, prueba.pedir(ctx)

    # Una sola petición sirve para ver si se refleja, dónde, y si rompe una consulta SQL.
    prueba, r = enviar(f"{marca}'\"<x>")
    if r is not None:
        yield from _reflejo(punto, nombre, marca, prueba, r)
        if ERRORES_SQL.search(r.texto) and not ERRORES_SQL.search(normal.texto):
            yield from _sql(punto, nombre, valor, enviar)
        if any(marca in v for _, v in r.cabeceras):
            yield from _cabeceras(punto, nombre, marca, enviar)
    if normal.estado in (404, 410):
        return  # detrás de una página que no está no hay nada más que buscar

    yield from _plantilla(punto, nombre, normal, enviar)
    if "redireccion" in clases or (normal.estado in REDIRECCIONES and valor and valor in unquote(normal.cabecera("location"))):
        yield from _redireccion(punto, nombre, marca, enviar)
    if "lfi" in clases:
        yield from _lectura(punto, nombre, normal, enviar)


def _hallazgo(tipo: str, titulo: str, severidad: str, confianza: str, punto: Punto, nombre: str, prueba: Punto, evidencia: str, remedio: str, tema: str, descripcion: str = "") -> Hallazgo:
    return Hallazgo(tipo, titulo, severidad, confianza, base_de(punto.url), url=punto.url, parametro=nombre, descripcion=descripcion, evidencia=limpiar(evidencia, 400),
                    reproducir=prueba.curl(), remedio=remedio, referencias=[f"https://portswigger.net/web-security/{tema}"])


def _contexto(texto: str, aguja: str, margen: int = 40) -> str:
    i = texto.find(aguja)
    return texto[max(0, i - margen):i + len(aguja) + margen]


def _reflejo(punto: Punto, nombre: str, marca: str, prueba: Punto, r: Respuesta) -> Iterator[Hallazgo]:
    if not r.es_html or marca not in r.texto:
        return
    en_atributo = re.search(rf"=\s*\"[^\"<>]*{marca}'\"|=\s*'[^'<>]*{marca}'", r.texto)
    if f"{marca}'\"<x>" in r.texto or re.search(rf"{marca}[^<\s]{{0,20}}<x>", r.texto):
        confianza, donde = "probable", "sin escapar en el HTML"
    elif en_atributo:
        confianza, donde = "revisar", "y cierra las comillas de un atributo"
    else:
        return
    csp = ", pero hay una Content-Security-Policy que puede frenarlo" if r.cabecera("content-security-policy") else ""
    yield _hallazgo("xss-reflejado", "Posible XSS reflejado", "media", confianza, punto, nombre, prueba, f"se refleja {donde}: …{_contexto(r.texto, marca)}…{csp}",
                    "Escapa la salida según el contexto.", "cross-site-scripting/reflected", "El navegador interpretaría como HTML lo que llega en el parámetro. Falta confirmarlo en un navegador.")


def _sql(punto: Punto, nombre: str, valor: str, enviar) -> Iterator[Hallazgo]:
    """Una comilla rompe la consulta y dos la arreglan: así se comporta una inyección real."""
    prueba, impar = enviar(f"{valor}'")
    _, par = enviar(f"{valor}''")
    if impar is None or not (error := ERRORES_SQL.search(impar.texto)):
        return
    equilibrada = par is not None and not ERRORES_SQL.search(par.texto)
    yield _hallazgo("inyeccion-sql", "Posible inyección SQL", "alta", "probable" if equilibrada else "revisar", punto, nombre, prueba,
                    f"con una comilla: «{error.group(0)}»" + ("; con dos, la página vuelve a funcionar" if equilibrada else ""),
                    "Usa consultas parametrizadas.", "sql-injection", "No se ha extraído ningún dato.")


def _cabeceras(punto: Punto, nombre: str, marca: str, enviar) -> Iterator[Hallazgo]:
    prueba, r = enviar(f"{marca}%0d%0aX-{marca}:%201", codificado=True)
    if r is not None and r.cabecera(f"x-{marca}"):
        yield _hallazgo("inyeccion-de-cabeceras", "Inyección de cabeceras HTTP (CRLF)", "media", "confirmada", punto, nombre, prueba,
                        f"el servidor devolvió la cabecera inventada X-{marca}", "Rechaza saltos de línea en valores que acaban en cabeceras.",
                        "request-smuggling/advanced/response-queue-poisoning", "Permite fijar cookies, redirigir o partir la respuesta.")


def _plantilla(punto: Punto, nombre: str, normal: Respuesta, enviar) -> Iterator[Hallazgo]:
    a, b = random.randint(2000, 9999), random.randint(2000, 9999)
    _, r = enviar(f"{{{{{a}*{b}}}}}${{{a}*{b}}}<%={a}*{b}%>#{{{a}*{b}}}")
    if r is None or str(a * b) not in r.texto or str(a * b) in normal.texto:
        return
    for sintaxis in ("{{%d*%d}}", "${%d*%d}", "<%%=%d*%d%%>", "#{%d*%d}"):
        c, d = random.randint(2000, 9999), random.randint(2000, 9999)
        prueba, r = enviar(sintaxis % (c, d))
        if r is not None and str(c * d) in r.texto:
            yield _hallazgo("inyeccion-de-plantilla", "Posible inyección en plantilla del servidor", "alta", "probable", punto, nombre, prueba,
                            f"{sintaxis % (c, d)} se convirtió en {c * d}", "No construyas plantillas con datos del usuario.", "server-side-template-injection",
                            "Suele permitir ejecutar código. Si el cálculo lo hace el navegador (AngularJS, Vue), es un XSS y no un fallo del servidor.")
            return


def _redireccion(punto: Punto, nombre: str, marca: str, enviar) -> Iterator[Hallazgo]:
    destino = f"{marca}.example"
    for intento in (f"https://{destino}/", f"//{destino}/", f"/\\{destino}/", f"https:{destino}"):
        prueba, r = enviar(intento)
        if r is None:
            return
        lugar = r.cabecera("location").strip().replace("\\", "/")
        if r.estado in REDIRECCIONES and re.match(rf"(?i)(?:https?:)?/{{0,3}}{re.escape(destino)}(?:[/?#:]|$)", lugar):
            yield _hallazgo("redireccion-abierta", "Redirección abierta", "media", "confirmada", punto, nombre, prueba, f"Location: {r.cabecera('location')}",
                            "Permite solo rutas propias o una lista cerrada de destinos.", "dom-based/open-redirection",
                            "Sola vale poco; encadenada con OAuth o SSRF puede ser grave.")
            return


def _lectura(punto: Punto, nombre: str, normal: Respuesta, enviar) -> Iterator[Hallazgo]:
    for intento, patron in LECTURAS:
        prueba, r = enviar(intento)
        if r is None:
            return
        if (m := patron.search(r.texto)) and not patron.search(normal.texto) and html.escape(intento) not in m.group(0):
            yield _hallazgo("lectura-de-ficheros", "Lectura de ficheros del servidor", "alta", "confirmada", punto, nombre, prueba, f"primera línea leída: {m.group(0)}",
                            "Resuelve la ruta y comprueba que sigue dentro de la carpeta permitida.", "file-path-traversal",
                            "Se ha leído un fichero estándar del sistema como prueba y nada más.")
            return
