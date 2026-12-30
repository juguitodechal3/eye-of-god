"""Las API de GraphQL: si enseñan su mapa y si alguna consulta da datos de personas a quien no ha entrado. Solo pregunta: nunca lanza un cambio."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from urllib.parse import quote

from ..analisis.parametros import es_peligrosa
from ..analisis.personales import mirar
from ..modelo import Hallazgo, cuenta, limpiar, orden_curl
from ..motor import Contexto
from ..red import Respuesta
from .comun import datos_a_la_vista

RUTAS_GRAPHQL = ("/graphql", "/api/graphql", "/v1/graphql", "/graphql/v1", "/query", "/gql")
INTROSPECCION = "{__schema{queryType{name} types{name}}}"
_TIPO = "kind name ofType{kind name ofType{kind name ofType{kind name ofType{kind name}}}}"
ENTERA = f"{{__schema{{queryType{{name}} types{{name fields{{name args{{name defaultValue type{{{_TIPO}}}}} type{{{_TIPO}}}}}}}}}}}"
CONSULTAS = {"normal": 25, "profundo": 150}
CAMPOS = 15
NUMEROS = (1, 2, 3)
_ES_GRAPHQL = re.compile(r'(?i)__typename|graphql|introspec|"errors"|\bquery\b')
_ENVOLTORIOS = {"edges", "node", "nodes", "items", "data", "results", "records", "content", "rows", "elementos", "resultados", "datos"}  # donde se guarda la lista de verdad
_DELICADO = (re.compile(r"(?i)pass|secret|token|hash|clave|contrase|api_?key"), re.compile(r"(?i)mail|correo|phone|tel|movil|dni|nif|ssn|card|tarjeta|iban|user|usuario"))
_CAMBIAN = {"create", "add", "insert", "update", "edit", "set", "send", "post", "save", "upload", "import", "run", "execute", "generate", "crear", "anadir", "enviar", "guardar",
            "cambiar", "poner", "subir", "lanzar", "ejecutar", "generar", "actualizar"}


@dataclass(frozen=True)
class Puerta:
    """Cómo hay que preguntarle."""
    url: str
    por_get: bool = False
    con_salto: bool = False  # hay filtros que solo buscan «__schema{», todo junto

    def _escrita(self, consulta: str) -> str:
        return consulta.replace("__schema", "__schema\n") if self.con_salto else consulta

    def pedir(self, ctx: Contexto, consulta: str, limite: int = 200_000) -> Respuesta | None:
        if self.por_get:
            return ctx.pedir(f"{self.url}?query={quote(self._escrita(consulta), safe='')}", limite=limite)
        return ctx.pedir(self.url, metodo="POST", cabeceras={"Content-Type": "application/json"}, cuerpo=json.dumps({"query": self._escrita(consulta)}).encode(), limite=limite)

    def curl(self, consulta: str) -> str:
        if self.por_get:
            return orden_curl(f"{self.url}?query={quote(self._escrita(consulta), safe='')}")
        return orden_curl(self.url, "POST", {"Content-Type": "application/json"}, json.dumps({"query": self._escrita(consulta)}))


def buscar(ctx: Contexto, base: str, raiz: str) -> Iterator[Hallazgo]:
    for ruta in RUTAS_GRAPHQL:
        if ctx.alcance.permite_url(raiz + ruta) and (abierta := _abrir(ctx, raiz + ruta)):
            yield _mapa(base, *abierta)
            yield from _datos(ctx, base, abierta[0])
            return


def _abrir(ctx: Contexto, url: str) -> tuple[Puerta, Respuesta] | None:
    """La forma de preguntar que enseña el mapa. Las raras solo se prueban si ahí hay de verdad una de estas API."""
    r = Puerta(url).pedir(ctx, INTROSPECCION)
    if _es_mapa(r):
        return Puerta(url), r
    if r is not None and r.estado == 405:
        r = Puerta(url, por_get=True).pedir(ctx, "{__typename}")
    if r is None or r.es_html or not _ES_GRAPHQL.search(r.texto):
        return None
    for puerta in (Puerta(url, con_salto=True), Puerta(url, por_get=True), Puerta(url, por_get=True, con_salto=True)):
        if _es_mapa(r := puerta.pedir(ctx, INTROSPECCION)):
            return puerta, r
    return None


def _es_mapa(r: Respuesta | None) -> bool:
    return r is not None and not r.es_html and re.search(r'"__schema"\s*:\s*\{', r.texto) is not None


def _mapa(base: str, puerta: Puerta, r: Respuesta) -> Hallazgo:
    tipos = [t for t in re.findall(r'"name"\s*:\s*"(\w+)"', r.texto) if not t.startswith("__")]
    truco = " y ".join(filter(None, ("con un salto de línea en medio" if puerta.con_salto else "", "pidiéndola por GET" if puerta.por_get else "")))
    return Hallazgo(
        "graphql-introspeccion", "GraphQL permite introspección", "info", "confirmada", base, url=puerta.url,
        descripcion="Revela todas las consultas y tipos de la API. No es un fallo por sí solo, pero es el mejor mapa para buscar fallos de permisos."
                    + (f" El sitio cree tenerla cerrada, pero {truco} sale igual." if truco else ""),
        evidencia=limpiar(f"{len(tipos)} tipos, por ejemplo: {', '.join(tipos[:8])}"), reproducir=puerta.curl(INTROSPECCION), remedio="Desactiva la introspección en producción.")


# ---- lo que contesta a cualquiera --------------------------------------------

def _datos(ctx: Contexto, base: str, puerta: Puerta) -> Iterator[Hallazgo]:
    r = puerta.pedir(ctx, ENTERA, limite=5_000_000)
    try:
        consultas = _consultas(json.loads(r.texto)["data"]["__schema"]) if r else []
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):  # cada servidor hace el mapa a su manera
        return
    tope = CONSULTAS.get(ctx.opciones.modo, 25)
    if len(consultas) > tope:
        ctx.nota(f"{puerta.url}: {cuenta(len(consultas) - tope, 'consulta', 'consultas')} de GraphQL sin probar, por el límite de {tope} por sitio.")
    for nombre, consulta in consultas[:tope]:
        r = puerta.pedir(ctx, consulta)
        if r is None or r.es_html or not ((p := mirar(r.texto)).con_claves or p.de_varios):
            continue
        h = datos_a_la_vista(base, puerta.url, p)
        h.parametro, h.reproducir = nombre, puerta.curl(consulta)
        h.descripcion = f"La consulta «{nombre}» de esta API de GraphQL contesta con datos de personas sin preguntar quién los pide."
        yield h


def _consultas(esquema: dict) -> list[tuple[str, str]]:
    """Las que se pueden lanzar sin saber nada más, primero las que piden algo delicado."""
    tipos = {t["name"]: t for t in esquema["types"]}
    lista = []
    for campo in tipos[esquema["queryType"]["name"]].get("fields") or ():
        nombre, seleccion = campo["name"], _seleccion(tipos, campo["type"])
        if seleccion is None or (args := _argumentos(campo)) is None or _cambia_algo(nombre):
            continue
        lista.append((nombre, f"{{{nombre}{seleccion}}}" if not args else "{" + " ".join(f"n{i}:{nombre}({args}:{i}){seleccion}" for i in NUMEROS) + "}"))
    return sorted(lista, key=lambda c: _rango(c[1]))


def _cambia_algo(nombre: str) -> bool:
    palabras = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|_", "-", nombre).lower()
    return es_peligrosa(f"/{palabras}") or palabras.split("-")[0] in _CAMBIAN


def _argumentos(campo: dict) -> str | None:
    """El que hay que dar, si es un número. Vacío si no hace falta ninguno, y nada si pide algo que no se sabe rellenar."""
    obligados = [a for a in campo["args"] if a["type"]["kind"] == "NON_NULL" and a.get("defaultValue") is None]
    if not obligados:
        return next((a["name"] for a in campo["args"] if a["name"].lower() == "id"), "")
    return obligados[0]["name"] if len(obligados) == 1 and _ultimo(obligados[0]["type"])["name"] in ("ID", "Int") else None


def _ultimo(tipo: dict) -> dict:
    """El de verdad: «una lista, que no puede faltar, de usuarios» → usuarios."""
    while tipo.get("ofType"):
        tipo = tipo["ofType"]
    return tipo


def _seleccion(tipos: dict[str, dict], tipo: dict, hondo: int = 0) -> str | None:
    """Los campos que se le piden: los sueltos y, si la lista va envuelta, los de dentro. Nada si no se sabe cuáles."""
    tipo = _ultimo(tipo)
    if tipo["kind"] in ("SCALAR", "ENUM"):
        return ""
    sueltos, envueltos = [], []
    for campo in tipos.get(tipo["name"], {}).get("fields") or ():
        if any(a["type"]["kind"] == "NON_NULL" and a.get("defaultValue") is None for a in campo["args"]):
            continue
        if _ultimo(campo["type"])["kind"] in ("SCALAR", "ENUM"):
            sueltos.append(campo["name"])
        elif campo["name"].lower() in _ENVOLTORIOS and hondo < 3 and (dentro := _seleccion(tipos, campo["type"], hondo + 1)):
            envueltos.append(campo["name"] + dentro)
    elegidos = [*envueltos, *sorted(sueltos, key=_rango)[:CAMPOS]]
    return f"{{{' '.join(elegidos)}}}" if elegidos else None


def _rango(texto: str) -> int:
    return next((i for i, patron in enumerate(_DELICADO) if patron.search(texto)), len(_DELICADO))
