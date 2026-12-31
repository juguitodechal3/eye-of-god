"""Lo que una web entiende y no enseña: parámetros que ningún enlace lleva, cookies sin proteger y firmas con una clave que se adivina."""

from __future__ import annotations

import json
import re
import secrets
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from urllib.parse import urlencode, urlsplit

from ..alcance import dominio_registrable, es_ip
from ..analisis.claves import contrasenas, tapar
from ..analisis.comparar import Pagina, comun, palabras
from ..analisis.firmas import auditar_jwt, clave_tonta, los_jwt, para_comprobar
from ..analisis.galletas import Galleta, leer
from ..analisis.parametros import con_hueco, es_estatica, es_peligrosa, forma
from ..analisis.puntos import Punto
from ..firmas.parametros import NOMBRES
from ..modelo import Hallazgo, cuenta, enmascarar, limpiar, orden_curl
from ..motor import Contexto
from ..red import Respuesta
from .comun import base_de, webs_principales
from .rastreo import anotar_parametros

PAGINAS_POR_SITIO = {"normal": 30, "profundo": 150}
TANDAS = (80, 20)  # cuántos nombres de golpe; si la página no admite tantos, menos
VISITAS = 3
MUCHOS = 12  # si una página hace caso a tantos, es que cambia por otra cosa
_POR_DENTRO = re.compile(r"(?i)traceback \(most recent|stack ?trace|\bat [\w.$]+\([\w.]+\.(?:java|cs|js|php):\d+|(?:fatal|parse) error.{0,80} on line \d+|phpinfo\(\)|debug ?toolbar|\bDB_(?:HOST|USER|NAME)\b|\bselect\b.{1,80}\bfrom\b.{1,80}\bwhere\b")


@dataclass
class Cosecha:
    escondidos: list[tuple[str, Respuesta | None]] = field(default_factory=list)  # nombre y qué enseña
    galletas: list[Galleta] = field(default_factory=list)
    jwt: set[str] = field(default_factory=set)
    normal: str = ""


def ejecutar(ctx: Contexto) -> str:
    paginas = elegir_paginas(ctx)
    nuevos, galletas, firmados = probar(ctx, paginas)
    firmados = {valor: (url, "") for url, valor in _ya_vistos(ctx)} | firmados
    for (base, nombre), g in galletas.items():
        inicio = ctx.estado.webs[base]["inicio"]
        firmados[g.valor] = (inicio, nombre)
        cookie_sin_proteger(ctx, base, inicio, g)
    return (f"{cuenta(nuevos, 'parámetro escondido', 'parámetros escondidos')} en {cuenta(len(paginas), 'página', 'páginas')}, "
            f"{cuenta(adivinar(ctx, firmados), 'firma adivinada', 'firmas adivinadas')}")


def probar(ctx: Contexto, paginas: list[str]) -> tuple[int, dict[tuple[str, str], Galleta], dict[str, tuple[str, str]]]:
    """Cuántos parámetros ha encontrado, las cookies que ponen esas páginas y los JWT que enseñan."""
    nuevos, galletas = 0, {}
    firmados: dict[str, tuple[str, str]] = {}
    for url, cosecha in ctx.paralelo(lambda u: _mirar(ctx, u), paginas, titulo="buscando lo escondido", pasos=2 * len(NOMBRES) // TANDAS[0] + 2 * VISITAS):
        if cosecha is None:
            continue
        for nombre, r in cosecha.escondidos:
            nuevos += 1
            _anotar(ctx, url, nombre, r, cosecha.normal)
        for g in cosecha.galletas:
            galletas.setdefault((base_de(url), g.nombre), g)
        for valor in cosecha.jwt:
            firmados.setdefault(valor, (url, ""))
    return nuevos, galletas, firmados


def adivinar(ctx: Contexto, firmados: dict[str, tuple[str, str]]) -> int:
    """`firmados`: valor → (dirección, nombre de la cookie). Cuántos llevan una clave que se sabe."""
    adivinadas = 0
    for valor, (url, nombre) in firmados.items():
        if hallada := clave_tonta(valor, _propias(urlsplit(url).hostname or "")):
            adivinadas += 1
            ctx.hallazgo(_firma(url, nombre, valor, *hallada))
        for codigo, titulo, severidad, evidencia in auditar_jwt(valor):
            ctx.hallazgo(_hallazgo_jwt(url, nombre, valor, codigo, titulo, severidad, evidencia))
    return adivinadas


def _hallazgo_jwt(url: str, nombre: str, valor: str, codigo: str, titulo: str, severidad: str, evidencia: str) -> Hallazgo:
    return Hallazgo(
        codigo, titulo, severidad, "confirmada", base_de(url), url=url, parametro=nombre or enmascarar(valor),
        reproducir=orden_curl(url),
        descripcion="El JWT presenta una debilidad detectable de forma pasiva sin alterar ni reenviar la credencial.",
        evidencia=limpiar(f"{evidencia}: {enmascarar(valor)}", 300),
        remedio="Usa algoritmos robustos, evita referencias externas jku/x5u o rutas en kid, no guardes secretos en el payload y fija exp.",
        referencias=["https://portswigger.net/web-security/jwt"])


def cookie_sin_proteger(ctx: Contexto, base: str, url: str, g: Galleta) -> None:
    if g.identifica and (falta := g.le_falta(base.startswith("https:"))):
        ctx.hallazgo(_cookie_floja(base, url, g, falta))


def elegir_paginas(ctx: Contexto, urls: Iterable[str] | None = None) -> list[str]:
    """Una por forma, primero las de más arriba."""
    tope, principales = PAGINAS_POR_SITIO.get(ctx.opciones.modo, 30), webs_principales(ctx)
    por_forma: dict[str, str] = {}
    candidatas = ([ctx.estado.webs[b]["inicio"] for b in principales] if urls is None else []) + sorted(ctx.estado.urls if urls is None else urls, key=lambda u: (urlsplit(u).path.count("/"), len(u), u))
    for url in candidatas:
        partes = urlsplit(url)
        if base_de(url) in principales and not (es_estatica(url) or es_peligrosa(url) or con_hueco(url) or partes.path.lower().endswith((".js", ".mjs", ".txt", ".xml", ".pdf", ".zip"))):
            por_forma.setdefault(forma(partes._replace(query="").geturl()), url)
    elegidas, por_sitio, sobran = [], {}, 0
    for url in por_forma.values():
        base = base_de(url)
        por_sitio[base] = por_sitio.get(base, 0) + 1
        if por_sitio[base] <= tope:
            elegidas.append(url)
        else:
            sobran += 1
    if sobran:
        ctx.nota(f"No se buscaron parámetros escondidos en {cuenta(sobran, 'página', 'páginas')}, por el límite de {tope} por sitio{'' if ctx.profundo else '; usa --profundo para más'}.")
    return elegidas


def _ya_vistos(ctx: Contexto) -> Iterator[tuple[str, str]]:
    """Los JWT que salieron al leer las páginas y el JavaScript."""
    fichero = ctx.carpeta / "secretos.jsonl"
    for linea in fichero.read_text(encoding="utf-8").splitlines() if fichero.exists() else ():
        dato = json.loads(linea)
        if dato["tipo"] == "JWT":
            yield dato["url"], dato["valor"]


# ---- parámetros ------------------------------------------------------------

def _mirar(ctx: Contexto, url: str) -> Cosecha:
    cosecha, punto = Cosecha(), Punto(url)

    def pedir(valores: dict[str, str]) -> Respuesta | None:
        partes = urlsplit(url)
        r = ctx.pedir(partes._replace(query="&".join(filter(None, (partes.query, urlencode(valores))))).geturl())
        if r is not None:
            cosecha.galletas += leer(r.todas("set-cookie"))
            cosecha.jwt |= los_jwt(r.texto)
        return r

    visitas = [r for _ in range(VISITAS) if (r := pedir({}))]
    if len(visitas) < VISITAS or visitas[0].estado in (404, 410, 429):
        return cosecha
    cosecha.normal = visitas[0].texto
    normal, baila = comun([Pagina.de(r) for r in visitas])
    conocidos = {n for n, _ in punto.parametros}
    nombres = [n for n in NOMBRES if n not in conocidos]

    def cambia(grupo: Sequence[str]) -> Respuesta | None:
        """La respuesta, si con esos nombres la página dice otra cosa que no sea repetirlos."""
        r = pedir(dict.fromkeys(grupo, "1"))
        sobra = baila | set(palabras(" ".join(grupo)))
        return r if r is not None and Pagina.de(r).sin(sobra) != normal.sin(sobra) else None

    for tanda in TANDAS:
        controles = [Pagina.de(r, " ".join(c)) for _ in range(VISITAS) if (r := pedir(dict.fromkeys(c := _inventados(tanda), "1")))]
        con_otros, tambien = comun(controles) if len(controles) == VISITAS else (None, set())
        if con_otros and con_otros.sin(baila | tambien) == normal.sin(baila | tambien):
            baila |= tambien
            break
    else:
        return cosecha  # le da igual cómo se llame: cambia con cualquier cosa
    hallados: dict[str, Respuesta | None] = {}
    grupos = [nombres[i:i + tanda] for i in range(0, len(nombres), tanda)]
    for grupo in grupos:
        for nombre in _aislar(grupo, cambia):
            # Otra vez él solo, y al lado uno inventado igual de largo: tiene que ser por el nombre.
            if all((r := cambia([nombre])) and not cambia(_inventados(1, len(nombre))) for _ in range(VISITAS)):
                hallados[nombre] = r
    hallados = dict.fromkeys(_repetidos(grupos, pedir)) | hallados
    if len(hallados) <= MUCHOS:
        cosecha.escondidos = list(hallados.items())
    return cosecha


def _inventados(cuantos: int, largo: int = 6) -> list[str]:
    return [f"z{secrets.token_hex(largo)}"[:max(largo, 6)] for _ in range(cuantos)]


def _aislar(grupo: Sequence[str], cambia) -> Iterator[str]:
    """Parte por la mitad hasta dar con los nombres que cambian la página."""
    if not grupo or not cambia(grupo):
        return
    if len(grupo) == 1:
        yield grupo[0]
        return
    medio = len(grupo) // 2
    yield from _aislar(grupo[:medio], cambia)
    yield from _aislar(grupo[medio:], cambia)


def _repetidos(grupos: Sequence[Sequence[str]], pedir) -> list[str]:
    """Los que la página copia en su código, aunque a la vista siga igual. Si copia también uno inventado, es que copia todo."""
    vistos = []
    for grupo in grupos:
        raiz, control = secrets.token_hex(2), _inventados(1)[0]
        marcas = {n: f"ojo{raiz}{k:02d}q" for k, n in enumerate([*grupo, control])}
        r = pedir(marcas)
        if r is None:
            continue
        if marcas[control] in r.texto:
            return []
        vistos += [n for n, marca in marcas.items() if marca in r.texto]
    return vistos


def _anotar(ctx: Contexto, url: str, nombre: str, r: Respuesta | None, normal: str) -> None:
    partes = urlsplit(url)
    con_el = partes._replace(query="&".join(filter(None, (partes.query, urlencode({nombre: "1"}))))).geturl()
    if "escondido" not in ctx.estado.urls.setdefault(con_el, []):
        ctx.estado.urls[con_el].append("escondido")
    anotar_parametros(ctx, con_el, "escondido")
    severidad, evidencia = "info", "la página copia lo que se le manda en él" if r is None else "con él, la página dice otra cosa"
    if r is not None:
        antes = set(contrasenas(normal))
        if claves := [c for c in contrasenas(r.texto) if c not in antes]:
            severidad = "alta"
            donde = r.texto.find(claves[0])
            evidencia = f"enseña {cuenta(len(claves), 'clave', 'claves')}: …{tapar(r.texto[max(0, donde - 60):donde + len(claves[0]) + 20])[0]}…"
        elif (m := _POR_DENTRO.search(r.texto)) and not _POR_DENTRO.search(normal):
            severidad, evidencia = "media", f"enseña cómo es por dentro: …{tapar(m.group(0))[0]}…"
    ctx.hallazgo(Hallazgo(
        "parametro-escondido", "Parámetro que ningún enlace enseña", severidad, "confirmada", base_de(url), url=url, parametro=nombre, evidencia=limpiar(evidencia, 300), reproducir=orden_curl(con_el),
        descripcion="La página le hace caso aunque nadie lo use. Suelen ser restos de cuando se programaba, sin las comprobaciones de los demás.",
        remedio="Quítalo de la versión pública, o exige permiso para usarlo.", referencias=["https://portswigger.net/web-security/information-disclosure"]))


# ---- cookies y firmas ------------------------------------------------------

def _cookie_floja(base: str, inicio: str, g: Galleta, falta: list[str]) -> Hallazgo:
    que_pasa = {"HttpOnly": "la puede leer cualquier script de la página", "Secure": "puede viajar sin cifrar", "SameSite": "otras webs pueden hacer que se mande"}
    return Hallazgo(
        "cookie-insegura", "Cookie de sesión sin proteger", "baja", "confirmada", base, url=inicio, parametro=g.nombre, reproducir=orden_curl(inicio),
        descripcion="Dice quién eres y le falta protección. Sola no es un fallo grave, pero hace mucho peor cualquier otro.",
        evidencia=f"le falta {' y '.join(falta)}: {'; '.join(que_pasa[f] for f in falta)}", remedio="Ponle HttpOnly, Secure y SameSite=Lax.",
        referencias=["https://developer.mozilla.org/docs/Web/HTTP/Cookies"])


def _firma(url: str, nombre: str, valor: str, formato: str, clave: str) -> Hallazgo:
    como = f"firmado con «{limpiar(clave, 80)}», una clave de las que prueba todo el mundo" if formato != "JWT sin firma" else "sin firmar"
    return Hallazgo(
        "firma-adivinable", "Credencial que cualquiera puede fabricar", "critica", "confirmada", base_de(url), url=url, parametro=nombre or enmascarar(valor), reproducir=f"{orden_curl(url)}\n{para_comprobar(formato, clave)}".strip(),
        descripcion="Con esa clave se puede escribir una credencial que diga ser quien sea, también quien administra, y el servidor la dará por buena. No se ha fabricado ni mandado ninguna.",
        evidencia=f"{formato}, {como}: {enmascarar(valor)}", remedio="Cambia la clave por una larga y al azar, guárdala fuera del código y da por perdidas las credenciales ya entregadas.",
        referencias=["https://portswigger.net/web-security/jwt"])


def _propias(host: str) -> list[str]:
    """Las que alguien sacaría del nombre del sitio."""
    if not host or es_ip(host):
        return []
    dominio = dominio_registrable(host)
    nombres = dict.fromkeys((host, dominio, dominio.split(".")[0], host.split(".")[0]))
    return [f"{antes}{forma_}{despues}" for n in nombres for forma_ in (n, n.capitalize(), n.upper())
            for antes, despues in (("", ""), ("", "-secret"), ("", "_secret"), ("", "secret"), ("", "-secret-key"), ("", "123"), ("", "1234"), ("", "2025"), ("", "2026"), ("", "!"), ("secret-", ""), ("secret_", ""), ("jwt-", ""))]
