"""Las claves de las IA de fuera. Se escriben en «Personalizar» o se ponen en el entorno, y de aquí solo salen hacia su dueño.

No van con los gustos: aquellos se enseñan en la página y están en la carpeta del programa, que se copia y se comparte.
"""

from __future__ import annotations

import json
import os
import re
import threading
from pathlib import Path
from urllib.parse import urlsplit

from ..alcance import es_interno, es_ip, es_privada
from ..modelo import escribir_privado

ENTORNO = {"api": ("ANTHROPIC_API_KEY",), "gemini": ("GEMINI_API_KEY", "GOOGLE_API_KEY"), "grok": ("XAI_API_KEY",), "openai": ("OPENAI_API_KEY",), "compat": ("EYEOFGOD_IA_CLAVE",)}
_cerrojo = threading.Lock()


def _ajustes() -> Path:
    suya = Path(os.environ.get("XDG_CONFIG_HOME", ""))
    return suya if suya.is_absolute() else Path.home() / ".config"


FICHERO = _ajustes() / "eyeofgod/claves-ia.json"


def _leer() -> dict[str, dict[str, str]]:
    """Lo guardado. De un fichero roto, lo que esté bien."""
    try:
        todo = json.loads(FICHERO.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(todo, dict):
        return {}
    return {voz: {k: v for k, v in datos.items() if k in ("clave", "direccion") and isinstance(v, str)} for voz, datos in todo.items() if voz in ENTORNO and isinstance(datos, dict)}


def _del_entorno(*nombres: str) -> str:
    return next((valor for nombre in nombres if (valor := os.environ.get(nombre, "").strip())), "")


def valor(voz: str) -> str:
    """La guardada o, si no hay, la del entorno."""
    guardado = _leer().get(voz, {})
    if clave := guardado.get("clave", ""):
        return clave
    return "" if guardado.get("direccion") else _del_entorno(*ENTORNO[voz])  # la del entorno es de la dirección del entorno, no de otra


def puesta(voz: str) -> str:
    """De dónde sale: «guardada», «entorno» o, si no hay, vacío."""
    return "guardada" if _leer().get(voz, {}).get("clave") else "entorno" if valor(voz) else ""


def direccion() -> str:
    """Dónde está la API compatible con OpenAI."""
    return _leer().get("compat", {}).get("direccion") or _del_entorno("EYEOFGOD_IA_URL").rstrip("/")


def comprobar_direccion(texto: object, con_clave: bool) -> str:
    texto = texto.strip().rstrip("/").removesuffix("/chat/completions") if isinstance(texto, str) else ""
    try:
        partes = urlsplit(texto)
        host, _ = partes.hostname or "", partes.port
    except ValueError:
        host = ""
    if not host or partes.scheme not in ("http", "https") or partes.query or partes.fragment or "@" in partes.netloc or not re.fullmatch(r"[\x21-\x7e]{1,300}", texto):
        raise ValueError("Esa dirección no vale. Tiene que ser como https://api.groq.com/openai/v1 o http://127.0.0.1:1234/v1.")
    cerca = es_privada(host) if es_ip(host) else es_interno(host)  # en tu equipo o en tu red
    if con_clave and partes.scheme == "http" and not cerca:
        raise ValueError("Con http tu clave viajaría a la vista de todos. Usa la dirección que empieza por https.")
    return texto


def _mismo_sitio(una: str, otra: str) -> bool:
    return bool(una) and urlsplit(una)[:2] == urlsplit(otra)[:2]


def algo_guardado(voz: str) -> bool:
    return voz in _leer()


def guardar(voz: object, clave: object, donde: object = "") -> None:
    """ValueError, sin repetir la clave, si algo no vale: entonces no se guarda nada."""
    if not isinstance(voz, str) or voz not in ENTORNO:
        raise ValueError("Esa IA no usa clave.")
    clave = clave.strip() if isinstance(clave, str) else None
    if clave is None or clave and not re.fullmatch(r"[\x21-\x7e]{1,500}", clave) or not clave and voz != "compat":
        raise ValueError("Eso no parece una clave: cópiala entera, sin espacios.")
    with _cerrojo:
        todo = _leer()
        nueva = {"clave": clave}
        if voz == "compat":
            antes = todo.get(voz, {})
            nueva["direccion"] = comprobar_direccion(donde, bool(clave))
            if not clave and not antes and nueva["direccion"] == direccion():
                return  # es la del entorno, sin cambios: guardarla la separaría de su clave
            if not clave and _mismo_sitio(antes.get("direccion", ""), nueva["direccion"]):
                nueva["clave"] = antes.get("clave", "")
        _escribir(todo | {voz: nueva})


def quitar(voz: object) -> None:
    if not isinstance(voz, str) or voz not in ENTORNO:
        raise ValueError("Esa IA no usa clave.")
    with _cerrojo:
        todo = _leer()
        if todo.pop(voz, None) is not None:
            _escribir(todo)


def _escribir(todo: dict) -> None:
    FICHERO.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    escribir_privado(FICHERO, json.dumps(todo, ensure_ascii=False, indent=1) + "\n")
