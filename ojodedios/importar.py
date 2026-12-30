"""Importa endpoints y hosts desde esquemas OpenAPI/Swagger JSON o colecciones Postman v2.1."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from .modelo import limpiar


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


def importar_fichero(ruta: Path) -> EsquemaImportado:
    """Lee un fichero JSON OpenAPI/Swagger o colección Postman."""
    texto = ruta.read_text(encoding="utf-8", errors="replace")
    try:
        datos = json.loads(texto)
    except ValueError as e:
        raise ValueError(f"no es un JSON válido ({e})") from None
    if not isinstance(datos, dict):
        raise ValueError("el fichero debe ser un objeto JSON")
    if "openapi" in datos or "swagger" in datos or "paths" in datos:
        return desde_openapi(datos)
    if "item" in datos or (isinstance(datos.get("info"), dict) and "postman" in str(datos["info"].get("schema", "")).lower()):
        return desde_postman(datos)
    raise ValueError("no parece un esquema OpenAPI/Swagger ni una colección de Postman")


def desde_openapi(datos: dict) -> EsquemaImportado:
    bases: list[str] = []
    for srv in datos.get("servers") or []:
        if isinstance(srv, dict) and isinstance(srv.get("url"), str) and srv["url"].startswith(("http://", "https://")):
            bases.append(srv["url"])
    if not bases and isinstance(datos.get("host"), str) and datos["host"]:
        esquemas = datos.get("schemes") or ["https"]
        base_path = str(datos.get("basePath") or "")
        bases.append(f"{esquemas[0]}://{datos['host']}{base_path}")
    base_url = bases[0] if bases else "https://objetivo.invalid"
    metodos_ok = {"get", "post", "put", "patch", "delete", "head", "options"}
    rutas: list[RutaImportada] = []
    hosts: set[str] = set()
    for b in bases:
        h = urlsplit(b).hostname
        if h:
            hosts.add(h.lower())
    for camino, ops in (datos.get("paths") or {}).items():
        if not isinstance(ops, dict) or not str(camino).startswith("/"):
            continue
        url = urljoin(base_url.rstrip("/") + "/", str(camino).lstrip("/"))
        comunes = _params_openapi(ops.get("parameters"))
        for metodo, op in ops.items():
            if metodo.lower() not in metodos_ok or not isinstance(op, dict):
                continue
            params = tuple(dict.fromkeys([*comunes, *_params_openapi(op.get("parameters"))]))
            rutas.append(RutaImportada(metodo.upper(), limpiar(url, 500), params))
    return EsquemaImportado("openapi", tuple(sorted(hosts)), tuple(rutas))


def desde_postman(datos: dict) -> EsquemaImportado:
    rutas: list[RutaImportada] = []
    hosts: set[str] = set()

    def recorrer(items: list) -> None:
        for item in items:
            if not isinstance(item, dict):
                continue
            if isinstance(item.get("item"), list):
                recorrer(item["item"])
            req = item.get("request")
            if not isinstance(req, dict):
                continue
            metodo = str(req.get("method") or "GET").upper()
            url_obj = req.get("url")
            url_txt = ""
            params: list[str] = []
            if isinstance(url_obj, str):
                url_txt = url_obj
            elif isinstance(url_obj, dict):
                url_txt = str(url_obj.get("raw") or "")
                for q in url_obj.get("query") or []:
                    if isinstance(q, dict) and q.get("key"):
                        params.append(limpiar(str(q["key"]), 60))
            url_txt = re.sub(r"\{\{[^}]+\}\}", "https://objetivo.invalid", url_txt).strip()
            if not url_txt.startswith(("http://", "https://")):
                continue
            host = urlsplit(url_txt).hostname
            if host and host != "objetivo.invalid":
                hosts.add(host.lower())
            rutas.append(RutaImportada(metodo, limpiar(url_txt, 500), tuple(dict.fromkeys(params))))

    recorrer(datos.get("item") or [])
    return EsquemaImportado("postman", tuple(sorted(hosts)), tuple(rutas))


def _params_openapi(lista) -> list[str]:
    if not isinstance(lista, list):
        return []
    return [limpiar(str(p["name"]), 60) for p in lista if isinstance(p, dict) and p.get("name")]
