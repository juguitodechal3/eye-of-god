"""Saca hosts, rutas y parámetros de un esquema OpenAPI/Swagger o de una colección de Postman, en JSON.

El fichero lo ha escrito otro, a veces el propio objetivo: puede traer cualquier cosa en cualquier sitio. Lo que no se entiende se salta."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

from .modelo import limpiar

SIN_SITIO = "objetivo.invalid"  # cuando el fichero no dice adónde va
LARGO = 2000  # más que esto no es una dirección ni un nombre
METODOS = {"get", "post", "put", "patch", "delete", "head", "options"}
_VARIABLE = re.compile(r"\{\{([^{}]{1,120})\}\}")
_PROTOCOLO = re.compile(r"(?i)([a-z][a-z0-9+.-]{0,20}|\{[^{}]{1,120}\})://")
_HUECO = re.compile(r"\{[^{}]{1,120}\}(?=[:/{]|\Z)")  # una variable que ocupa el sitio entero, no «{cliente}.acme.test»
_EN_LA_RUTA = re.compile(r"/:([^/?#]{1,120})")


@dataclass(frozen=True)
class RutaImportada:
    metodo: str
    url: str
    parametros: tuple[str, ...] = ()


@dataclass(frozen=True)
class EsquemaImportado:
    tipo: str  # "openapi" o "postman"
    hosts: tuple[str, ...]
    rutas: tuple[RutaImportada, ...]


MAXIMO_SEMILLAS = 500


def importar_fichero(ruta: Path) -> EsquemaImportado:
    """Lee el fichero, sea de los que sea. Si no puede, lanza un ValueError que dice por qué."""
    return importar_texto(ruta.read_text(encoding="utf-8-sig", errors="replace"))


def importar_texto(texto: str) -> EsquemaImportado:
    """Analiza un esquema OpenAPI/Swagger o colección de Postman en JSON desde texto."""
    try:
        datos = json.loads(texto)
    except json.JSONDecodeError as e:
        if not texto.lstrip().startswith(("{", "[")) and ("openapi:" in texto or "swagger:" in texto):
            raise ValueError("está en YAML y solo sé leer JSON: conviértelo antes, por ejemplo con yq") from None
        raise ValueError(f"no es un JSON válido: se rompe en la línea {e.lineno}") from None
    except (ValueError, RecursionError):
        raise ValueError("no es un JSON que se pueda leer: tiene demasiados niveles o un número enorme") from None
    if not isinstance(datos, dict):
        raise ValueError("el fichero debe ser un objeto JSON")
    if "openapi" in datos or "swagger" in datos or "paths" in datos:
        return desde_openapi(datos)
    if "item" in datos or "postman" in _texto(_dic(datos.get("info")).get("schema")).lower():
        return desde_postman(datos)
    raise ValueError("no parece un esquema OpenAPI/Swagger ni una colección de Postman")


def semillas_de(esquema: EsquemaImportado, maximo: int = MAXIMO_SEMILLAS) -> list[str]:
    """Convierte las rutas de un esquema en URLs o caminos listos para pasar a rastreo."""
    prefijos = (f"http://{SIN_SITIO}", f"https://{SIN_SITIO}")
    vistas: list[str] = []
    for ruta in esquema.rutas:
        url = ruta.url.strip()
        for prefijo in prefijos:
            if url.startswith(prefijo):
                url = url.removeprefix(prefijo) or "/"
                break
        if url and (url.startswith(("http://", "https://", "/"))) and len(url) <= LARGO and url not in vistas:
            vistas.append(url)
            if len(vistas) >= maximo:
                break
    return vistas


def cargar_semillas(ruta: Path | str, maximo: int = MAXIMO_SEMILLAS) -> list[str]:
    """Lee semillas desde un JSON OpenAPI/Postman o desde una lista de rutas (URLs o «METODO URL»)."""
    texto = Path(ruta).read_text(encoding="utf-8-sig", errors="replace")
    if texto.lstrip().startswith("{"):
        return semillas_de(importar_texto(texto), maximo)
    vistas: list[str] = []
    for cruda in texto.splitlines():
        linea = cruda.split("#", 1)[0].strip()
        if not linea:
            continue
        partes = linea.split()
        candidato = partes[1] if len(partes) >= 2 and partes[0].lower() in METODOS else partes[0]
        candidato = limpiar(candidato, LARGO)
        if candidato.startswith(("http://", "https://", "/")) and candidato not in vistas:
            vistas.append(candidato)
            if len(vistas) >= maximo:
                break
    return vistas


# ---- OpenAPI y Swagger --------------------------------------------------------


def desde_openapi(datos: dict) -> EsquemaImportado:
    generales = _servidores(datos) or _de_swagger_2(datos)
    bases, rutas = dict.fromkeys(generales), []
    for camino, ruta in _dic(datos.get("paths")).items():
        if not camino.startswith("/"):
            continue  # «x-…»: apuntes de quien lo hizo
        ruta = _seguir(datos, ruta)
        comunes = _parametros(datos, ruta.get("parameters"))
        for metodo, op in ruta.items():
            if metodo.lower() not in METODOS or not isinstance(op, dict):
                continue
            suyas = _servidores(op) or _servidores(ruta) or generales
            bases |= dict.fromkeys(suyas)
            rutas.append(_ruta(metodo, suyas[0] + camino, [*comunes, *_parametros(datos, op.get("parameters")), *_del_cuerpo(datos, op)]))
    return EsquemaImportado("openapi", _hosts(bases), tuple(rutas))


def _servidores(cosa: dict) -> list[str]:
    """De dónde cuelgan las rutas, con lo que valen de serie sus variables."""
    bases = []
    for servidor in map(_dic, _lista(cosa.get("servers"))):
        url = _texto(servidor.get("url"))
        for nombre, variable in _dic(servidor.get("variables")).items():
            if valor := _texto(_dic(variable).get("default")):
                url = url.replace(f"{{{nombre}}}", valor)[:LARGO]
        if url:
            bases.append(_base(url))
    return bases


def _de_swagger_2(datos: dict) -> list[str]:
    esquemas, sitio = _lista(datos.get("schemes")), _texto(datos.get("host"))
    protocolo = "http" if "http" in esquemas and "https" not in esquemas else "https"
    return [_base((f"{protocolo}://{sitio}/" if sitio else "/") + _texto(datos.get("basePath")).lstrip("/"))]


def _base(url: str) -> str:
    """Entera y sin la barra final. Puede venir solo la ruta: entonces es el mismo sitio donde estaba el fichero, y eso aquí no se sabe."""
    if url.startswith("//"):
        url = f"https:{url}"
    return (url if "://" in url else f"https://{SIN_SITIO}/{url.lstrip('/')}").rstrip("/")


def _parametros(datos: dict, lista) -> list[str]:
    nombres = []
    for p in _lista(lista):
        p = _seguir(datos, p)
        if p.get("in") == "body":  # en Swagger 2 su nombre es de adorno: lo que se envía son sus campos
            nombres += _campos(datos, p.get("schema"))
        else:
            nombres.append(_texto(p.get("name")))
    return nombres


def _del_cuerpo(datos: dict, op: dict) -> list[str]:
    formatos = _dic(_seguir(datos, op.get("requestBody")).get("content")).values()
    return [nombre for formato in formatos for nombre in _campos(datos, _dic(formato).get("schema"))]


def _campos(datos: dict, esquema) -> list[str]:
    """Los campos de un esquema y de los que lo forman. Puede contenerse a sí mismo: cada uno se mira una vez."""
    nombres, vistos, quedan = [], {}, [esquema]
    while quedan:
        este = _seguir(datos, quedan.pop())
        if not este or id(este) in vistos:
            continue
        vistos[id(este)] = este
        nombres += _dic(este.get("properties"))
        quedan += reversed([*(parte for clave in ("allOf", "anyOf", "oneOf") for parte in _lista(este.get(clave))), este.get("items")])
    return nombres


def _seguir(datos: dict, cosa) -> dict:
    """Lo que hay donde apunta su «$ref», si apunta a este mismo fichero."""
    for _ in range(20):  # uno puede llevar a otro, y en un fichero roto a sí mismo
        cosa = _dic(cosa)
        ref = _texto(cosa.get("$ref"))
        if not ref.startswith("#/"):
            return cosa
        cosa = datos
        for trozo in ref[2:].split("/"):
            trozo = unquote(trozo).replace("~1", "/").replace("~0", "~")
            if isinstance(cosa, list):
                cosa = cosa[int(trozo)] if re.fullmatch(r"[0-9]{1,9}", trozo) and int(trozo) < len(cosa) else None
            else:
                cosa = _dic(cosa).get(trozo)
    return {}


# ---- Postman ------------------------------------------------------------------


def desde_postman(datos: dict) -> EsquemaImportado:
    rutas, quedan = [], [(datos, {})]
    while quedan:  # carpetas dentro de carpetas, cada una con sus variables
        cosa, variables = quedan.pop()
        if suyas := _variables(cosa.get("variable")):
            variables = variables | suyas
        quedan += [(_dic(dentro), variables) for dentro in reversed(_lista(cosa.get("item")))]
        if ruta := _de_postman(cosa.get("request"), variables):
            rutas.append(ruta)
    return EsquemaImportado("postman", _hosts(r.url for r in rutas), tuple(rutas))


def _de_postman(peticion, variables: dict[str, str]) -> RutaImportada | None:
    pide = peticion if isinstance(peticion, dict) else {"url": peticion}  # puede ser solo la dirección
    url = _dic(pide.get("url"))
    entera = _texto(pide.get("url")) or _texto(url.get("raw")) or _por_trozos(url)
    camino, hay, consulta = entera.partition("?")
    camino = _con_sitio(_con_valores(camino, variables))
    if not camino:
        return None
    consulta = _con_valores(consulta, {})  # sin lo que valen: ahí es donde van las claves
    nombres = [*_EN_LA_RUTA.findall(camino), *(nombre for nombre, _ in parse_qsl(consulta.partition("#")[0], keep_blank_values=True)),
               *(_con_valores(_texto(_dic(q).get("key")), {}) for q in _lista(url.get("query"))), *_del_cuerpo_de_postman(_dic(pide.get("body")))]
    return _ruta(_texto(pide.get("method")) or "GET", _EN_LA_RUTA.sub(r"/{\1}", camino) + hay + consulta, nombres)


def _variables(lista) -> dict[str, str]:
    """Lo que vale cada una. Al compartir una colección se suelen vaciar: esas, como si no estuvieran."""
    return {_texto(v.get("key")): valor for v in map(_dic, _lista(lista)) if (valor := _texto(v.get("value")))}


def _con_valores(texto: str, variables: dict[str, str]) -> str:
    """Pone lo que vale cada variable, que puede llevar otras dentro. De la que no se sabe queda su nombre: {id}."""
    for _ in range(5):
        antes, texto = texto, _VARIABLE.sub(lambda m: variables.get(m[1].strip(), m[0]), texto)[:LARGO]
        if texto == antes:
            break
    return _VARIABLE.sub(lambda m: f"{{{m[1].strip().lstrip('$')}}}", texto)


def _con_sitio(direccion: str) -> str:
    """Con su protocolo y su sitio, aunque dependan de una variable que no se sabe. Nada si no es de la web."""
    protocolo = "https"
    if m := _PROTOCOLO.match(direccion):
        protocolo, direccion = "https" if m[1].startswith("{") else m[1].lower(), direccion[m.end():]
    elif direccion.startswith("/"):
        direccion = SIN_SITIO + direccion
    elif not _HUECO.match(direccion):
        protocolo = "http"  # lo que supone Postman si no se le dice
    if not direccion or protocolo not in ("http", "https"):
        return ""
    if m := _HUECO.match(direccion):
        direccion = SIN_SITIO + direccion[m.end():]
    return f"{protocolo}://{direccion}"


def _por_trozos(url: dict) -> str:
    def unir(clave: str, separador: str) -> str:
        trozos = url.get(clave)
        return separador.join(map(_texto, trozos))[:LARGO] if isinstance(trozos, list) else _texto(trozos)
    protocolo, sitio, puerto, camino = _texto(url.get("protocol")), unir("host", "."), _texto(url.get("port")), unir("path", "/")
    if sitio:
        sitio = (f"{protocolo}://" if protocolo else "") + sitio + (f":{puerto}" if puerto else "")
    return sitio + (f"/{camino.lstrip('/')}" if camino else "")


def _del_cuerpo_de_postman(cuerpo: dict) -> list[str]:
    nombres = [*(_texto(_dic(campo).get("key")) for modo in ("urlencoded", "formdata") for campo in _lista(cuerpo.get(modo))), *_dic(cuerpo.get("graphql"))]
    try:
        dentro = json.loads(_VARIABLE.sub("0", cuerpo.get("raw") or ""))  # {"id": {{id}}} no es JSON hasta que se rellena
    except (TypeError, ValueError, RecursionError):  # XML, texto suelto o nada
        return nombres
    return nombres + [nombre for objeto in (dentro if isinstance(dentro, list) else [dentro]) for nombre in _dic(objeto)]


# ---- lo común -----------------------------------------------------------------


def _ruta(metodo: str, url: str, nombres: Iterable[str]) -> RutaImportada:
    limpios = dict.fromkeys(limpiar(nombre, 60) for nombre in nombres)
    return RutaImportada(limpiar(metodo, 20).upper(), limpiar(url, 500), tuple(nombre for nombre in limpios if nombre))


def _hosts(urls: Iterable[str]) -> tuple[str, ...]:
    """Los sitios que se sabe cuáles son: ni los que dependen de una variable ni los mal escritos."""
    hosts = set()
    for url in urls:
        try:
            hosts.add(urlsplit(limpiar(url, 500)).hostname or "")
        except ValueError:
            continue
    return tuple(sorted(h for h in hosts if h and h != SIN_SITIO and "{" not in h))


def _dic(cosa) -> dict:
    return cosa if isinstance(cosa, dict) else {}


def _lista(cosa) -> list:
    return cosa if isinstance(cosa, list) else []


def _texto(cosa) -> str:
    """Lo escrito, también si es un número: «port» y «default» vienen de las dos maneras."""
    return str(cosa)[:LARGO] if isinstance(cosa, (str, int, float)) and not isinstance(cosa, bool) else ""
