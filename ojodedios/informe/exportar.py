"""Exporta los hallazgos de un escaneo a SARIF 2.1.0, JSON estructurado o CSV."""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import asdict
from pathlib import Path
from urllib.parse import quote, unquote

from .. import __version__, marcas
from ..modelo import Estado, Hallazgo, escribir_privado, limpiar

FORMATOS = ("sarif", "json", "csv")
_NIVEL_SARIF = {"critica": "error", "alta": "error", "media": "warning", "baja": "note", "info": "note"}
_CVSS_SARIF = {"critica": "9.1", "alta": "7.5", "media": "5.3", "baja": "3.1", "info": "0.0"}


def exportar(estado: Estado, formato: str, carpeta: Path | None = None) -> str:
    """Devuelve el contenido listo para escribir o imprimir."""
    if formato not in FORMATOS:
        raise ValueError(f"formato desconocido «{limpiar(formato, 20)}»; valen {', '.join(FORMATOS)}")
    if carpeta:
        estado, _ = marcas.sin_falsos(estado, marcas.leer(carpeta))
    if formato == "sarif":
        return json.dumps(a_sarif(estado), ensure_ascii=False, indent=2) + "\n"
    if formato == "json":
        return json.dumps(a_json(estado), ensure_ascii=False, indent=2) + "\n"
    return a_csv(estado)


def guardar(estado: Estado, formato: str, destino: Path, carpeta: Path | None = None) -> Path:
    """Escribe la exportación con permisos privados (600)."""
    contenido = exportar(estado, formato, carpeta)
    escribir_privado(destino, contenido)
    return destino


def a_json(estado: Estado) -> dict:
    """Resumen estructurado del escaneo para integraciones o scripts."""
    hallazgos = estado.ordenados()
    recuento: dict[str, int] = {}
    for h in hallazgos:
        recuento[h.severidad] = recuento.get(h.severidad, 0) + 1
    return {
        "herramienta": "Eye of God",
        "version": __version__,
        "programa": estado.programa,
        "inicio": estado.inicio,
        "fin": estado.fin,
        "resumen": {
            "total_hallazgos": len(hallazgos),
            "severidades": recuento,
            "subdominios": len(estado.subdominios),
            "sitios": len(estado.webs),
            "ips": len(estado.ips),
        },
        "hallazgos": [asdict(h) | {"id": h.id} for h in hallazgos],
    }


def a_sarif(estado: Estado) -> dict:
    """SARIF 2.1.0 con lo que pide GitHub Code Scanning, que lo pensó para ficheros de un repositorio y no para sitios."""
    por_tipo: dict[str, list[Hallazgo]] = {}
    for h in estado.ordenados():
        por_tipo.setdefault(h.tipo, []).append(h)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Eye of God", "version": __version__, "rules": [_regla(tipo, suyos) for tipo, suyos in por_tipo.items()]}},
            "results": [_resultado(h, estado.programa) for h in estado.ordenados()],
        }],
    }


def _regla(tipo: str, hallazgos: list[Hallazgo]) -> dict:
    """GitHub enseña en cada alerta el título de su regla: si los de este tipo tienen títulos distintos, vale el del tipo."""
    peor, nombre = hallazgos[0], tipo.replace("-", " ")
    un_titulo = len({h.titulo for h in hallazgos}) == 1
    return {
        "id": tipo,
        "name": nombre.title().replace(" ", ""),
        "shortDescription": {"text": limpiar(peor.titulo, 200) if un_titulo else nombre.capitalize()},
        "fullDescription": {"text": limpiar(peor.descripcion or peor.titulo, 1000)},
        "help": {"text": limpiar(peor.remedio or "Revisar y mitigar este hallazgo.", 1000)},
        "properties": {"security-severity": _CVSS_SARIF[peor.severidad], "tags": ["security", peor.severidad]},
    }


def _resultado(h: Hallazgo, programa: str) -> dict:
    return {
        "ruleId": h.tipo,
        "level": _NIVEL_SARIF[h.severidad],
        "message": {"text": _mensaje(h)},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": _como_fichero(h.url or h.activo or programa)},
            "region": {"startLine": 1, "startColumn": 1, "endLine": 1, "endColumn": 2},  # no hay líneas que señalar, pero sin ellas no lo acepta
        }}],
        "partialFingerprints": {"primaryLocationLineHash": h.id},  # la única huella que mira para saber si ya la conocía
        "properties": {
            "severidad": h.severidad,
            "confianza": h.confianza,
            "activo": h.activo,
            "url": h.url,
            "parametro": h.parametro,
            "referencias": h.referencias,
            "evidencia": limpiar(h.evidencia, 500),
        },
    }


def _como_fichero(ubicacion: str) -> str:
    """«https://a.test:8443/x/y?z» como «a.test%3A8443/x/y»: con un esquema delante, o algo que lo parezca, GitHub rechaza la subida entera."""
    camino = re.split("[?#]", limpiar(ubicacion, 500))[0]
    sitio, _, ruta = (camino.partition("://")[2] or camino).partition("/")
    trozos = [sitio.rpartition("@")[2], *unquote(ruta).split("/")]
    return "/".join(quote(t, safe="") for t in trozos if t not in ("", ".", "..")) or "objetivo"


def a_csv(estado: Estado) -> str:
    """Tabla CSV de hallazgos (con protección frente a fórmulas en hojas de cálculo)."""
    salida = io.StringIO()
    escritor = csv.writer(salida)
    escritor.writerow(["id", "severidad", "confianza", "tipo", "titulo", "activo", "url", "parametro", "referencias", "evidencia", "remedio"])
    for h in estado.ordenados():
        refs = ", ".join(h.referencias)
        escritor.writerow([_celda(x) for x in (h.id, h.severidad, h.confianza, h.tipo, h.titulo, h.activo, h.url, h.parametro, refs, h.evidencia, h.remedio)])
    return salida.getvalue()


def _celda(valor: str) -> str:
    texto = limpiar(valor, 500)
    return f"'{texto}" if texto and texto[0] in ("=", "+", "-", "@") else texto


def _mensaje(h: Hallazgo) -> str:
    partes = [limpiar(h.titulo, 200)]
    if h.url or h.activo:
        partes.append(limpiar(h.url or h.activo, 500))
    if h.parametro:
        partes.append(f"parámetro: {limpiar(h.parametro, 80)}")
    if h.referencias:
        partes.append(f"ref: {limpiar(h.referencias[0], 60)}")
    if h.evidencia:
        partes.append(limpiar(h.evidencia, 240))
    return " — ".join(partes)
