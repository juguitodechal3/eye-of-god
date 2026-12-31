"""Quién piensa por el dios: nadie, el programa «claude», Ollama o una IA de fuera con tu clave (Claude, Gemini, Grok, OpenAI y las que hablan como ella)."""

from __future__ import annotations

import http.client
import importlib.util
import json
import os
import re
import shutil
import tempfile
import threading
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .. import externas, gustos
from ..modelo import limpiar
from . import llaves

OLLAMA = ("127.0.0.1", 11434)
MODELO_API = "claude-opus-5-6"
PLAZO = 300  # segundos para una respuesta entera
_ENTRAR = "Pégala en «Personalizar», o entra con «ant auth login» en una terminal y vuelve a abrir el programa."


class ErrorOraculo(Exception):
    """El dios no puede contestar. El texto dice por qué y qué hacer."""


@dataclass(frozen=True)
class Motor:
    nombre: str
    llega: str  # adónde va lo que se le cuenta
    hablar: Callable[[str, str, list[str], str, threading.Event], Iterator[str]] | None = None
    falta: Callable[[], str] = lambda: ""  # qué hace falta para usarlo; vacío si está listo
    tope: int = 80_000  # letras del escaneo que le caben
    modelo: str = ""  # el que usa si no se elige otro
    donde: str = ""  # la página donde se saca su clave


def _en_orden(datos: str, charla: list[str]) -> list[dict]:
    """La charla por turnos. El escaneo va dentro del primero, marcado como datos."""
    turnos = [{"role": "assistant" if n % 2 else "user", "content": texto} for n, texto in enumerate(charla)]
    turnos[0]["content"] = f"<escaneo>\n{datos}\n</escaneo>\n\n{turnos[0]['content']}"
    return turnos


# ---- el programa «claude» -----------------------------------------------------

def _donde_claude() -> str:
    suyo = Path.home() / ".local/bin/claude"  # quien abre la ventana desde el escritorio no suele tenerlo en el PATH
    return shutil.which("claude") or (str(suyo) if os.access(suyo, os.X_OK) else "")


def _claude(sistema: str, datos: str, charla: list[str], modelo: str, callar: threading.Event) -> Iterator[str]:
    """Sin herramientas, sin sesión guardada y en una carpeta vacía: solo puede hablar."""
    orden = [_donde_claude(), "-p", "--safe-mode", "--tools", "", "--strict-mcp-config", "--no-session-persistence", "--output-format", "stream-json", "--include-partial-messages", "--verbose",
             "--system-prompt", sistema, *(["--model", modelo] if modelo else [])]
    hablado = "\n\n".join(f"{'Tú' if n % 2 else 'La persona'}: {texto}" for n, texto in enumerate(charla[:-1]))
    entrada = f"<escaneo>\n{datos}\n</escaneo>\n\n" + (f"Lo que lleváis hablado:\n\n{hablado}\n\nAhora te dice: " if hablado else "") + charla[-1]
    entorno = {k: v for k, v in os.environ.items() if k not in ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT")}
    with tempfile.TemporaryDirectory(prefix="ojo-") as vacia:
        try:
            for linea in externas.lineas(orden, entrada, callar, PLAZO, cwd=vacia, env=entorno):
                try:
                    dato = json.loads(linea)
                    delta = dato["event"].get("delta", {}) if dato["type"] == "stream_event" else {}
                except (ValueError, LookupError, TypeError, AttributeError):
                    continue
                if delta.get("type") == "text_delta":
                    yield str(delta.get("text", ""))
                elif dato["type"] == "result":
                    if dato.get("is_error"):
                        raise ErrorOraculo(_queja_de_claude(str(dato.get("result") or "")))
                    return
        except TimeoutError:
            raise ErrorOraculo("«claude» tarda demasiado. Prueba otra vez.") from None
        except OSError as e:
            raise ErrorOraculo(f"No se puede abrir «claude»: {e.strerror or e}.") from None
    if not callar.is_set():
        raise ErrorOraculo("«claude» no ha contestado. Ábrelo en una terminal y mira si te deja entrar.")


def _queja_de_claude(texto: str) -> str:
    if any(x in texto.lower() for x in ("/login", "api key", "authenticat", "oauth")):
        return "«claude» pide que entres con tu cuenta. Ábrelo en una terminal y escribe /login."
    if "limit" in texto.lower():
        return f"Has llegado al límite de uso de Claude. Dice: {limpiar(texto, 200)}"
    return f"«claude» ha fallado. Dice: {limpiar(texto, 300) or 'nada'}"


# ---- la API de Claude ---------------------------------------------------------

def _hay_paquete() -> bool:
    return importlib.util.find_spec("anthropic") is not None


def _api(sistema: str, datos: str, charla: list[str], modelo: str, callar: threading.Event) -> Iterator[str]:
    turnos = _en_orden(datos, charla)
    turnos[0]["content"] = [{"type": "text", "text": turnos[0]["content"], "cache_control": {"type": "ephemeral"}}]  # lo largo se paga una vez por charla
    cuerpo = {"model": modelo or MODELO_API, "max_tokens": 16_000, "system": sistema, "messages": turnos, "output_config": {"effort": "medium"}}
    if not _hay_paquete():
        yield from _api_directa(cuerpo, callar)
        return
    import anthropic  # pesa y casi nadie lo tiene: solo se carga si se ha elegido

    guardada = {"api_key": llaves.valor("api")} if llaves.puesta("api") == "guardada" else {}  # si no, el paquete sabe buscar la suya
    try:
        with anthropic.Anthropic(timeout=PLAZO, **guardada).beta.messages.stream(
                **cuerpo, betas=["server-side-fallback-2026-07-01"], fallbacks="default") as corriente:
            for texto in corriente.text_stream:
                if callar.is_set():
                    return
                yield texto
            final = corriente.get_final_message().stop_reason
    except anthropic.RateLimitError:
        raise ErrorOraculo("Has llegado al límite de peticiones de la API de Claude. Espera un poco.") from None
    except (anthropic.AuthenticationError, anthropic.PermissionDeniedError):
        raise ErrorOraculo(f"La API de Claude no te deja entrar: revisa tu clave. {_ENTRAR}") from None
    except anthropic.APIConnectionError:
        raise ErrorOraculo("No hay conexión con la API de Claude.") from None
    except anthropic.APIError as e:
        raise ErrorOraculo(f"La API de Claude ha fallado. Dice: {limpiar(str(e), 300)}") from None
    except TypeError as e:
        raise ErrorOraculo(f"Falta tu clave de la API de Claude. {_ENTRAR}" if "authentication" in str(e) else "El paquete «anthropic» de este equipo es antiguo: actualízalo.") from None
    except anthropic.AnthropicError:
        raise ErrorOraculo(f"Falta tu clave de la API de Claude. {_ENTRAR}") from None
    yield from _al_acabar(final)


# ---- Ollama -------------------------------------------------------------------

def _ollama(sistema: str, datos: str, charla: list[str], modelo: str, callar: threading.Event) -> Iterator[str]:
    try:
        with closing(http.client.HTTPConnection(*OLLAMA, timeout=PLAZO)) as c:
            modelos = [m["name"] for m in _pedir(c, "GET", "/api/tags").get("models", [])] if not modelo else [modelo]
            if not modelos:
                raise ErrorOraculo("Ollama no tiene ningún modelo. Baja uno con «ollama pull» y vuelve a probar.")
            mensajes = [{"role": "system", "content": sistema}, *_en_orden(datos, charla)]
            c.request("POST", "/api/chat", json.dumps({"model": modelos[0], "messages": mensajes, "stream": True, "options": {"num_ctx": 24_576}}), {"Content-Type": "application/json"})
            respuesta = c.getresponse()
            if respuesta.status >= 400:
                cuerpo = respuesta.read(4096).decode(errors="replace")
                raise ErrorOraculo(f"Ollama ha devuelto HTTP {respuesta.status}: {limpiar(cuerpo, 240) or respuesta.reason}")
            while not callar.is_set() and (linea := respuesta.readline(1_000_000)):
                dato = json.loads(linea)
                if dato.get("error"):
                    raise ErrorOraculo(f"Ollama ha fallado. Dice: {limpiar(str(dato['error']), 300)}")
                yield str(dato.get("message", {}).get("content", ""))
                if dato.get("done"):
                    return
    except ConnectionError:
        raise ErrorOraculo("Ollama no está en marcha en este equipo. Ábrelo con «ollama serve».") from None
    except TimeoutError:
        raise ErrorOraculo("Ollama tarda demasiado. Prueba con un modelo más pequeño.") from None
    except (OSError, http.client.HTTPException, ValueError, LookupError, TypeError, AttributeError):
        raise ErrorOraculo("No se entiende lo que contesta Ollama.") from None


def _pedir(c: http.client.HTTPConnection, metodo: str, ruta: str) -> dict:
    c.request(metodo, ruta)
    respuesta = c.getresponse()
    if respuesta.status >= 400:
        raise ErrorOraculo(f"Ollama ha devuelto HTTP {respuesta.status}.")
    return json.loads(respuesta.read(5_000_000))


# ---- las que se piden por internet con una clave --------------------------------

SITIOS = {"api": "https://api.anthropic.com/v1", "gemini": "https://generativelanguage.googleapis.com/v1beta/openai", "grok": "https://api.x.ai/v1", "openai": "https://api.openai.com/v1"}
_NO_HABLAN = re.compile(r"(?i)embed|image|imagen|veo|tts|audio|speech|whisper|dall-e|moderation|realtime|transcri|sora|live|video|robotics")
_CORTADO = "\n\n(Se ha cortado aquí. Pregunta por lo que falta.)"


def _sitio(voz: str) -> str:
    return llaves.direccion() if voz == "compat" else SITIOS[voz]


def _cabeceras(voz: str, clave: str) -> dict[str, str]:
    if voz == "api":
        return {"Content-Type": "application/json", "x-api-key": clave, "anthropic-version": "2026-10-21", "anthropic-beta": "server-side-fallback-2026-07-01"}
    return {"Content-Type": "application/json", **({"Authorization": f"Bearer {clave}"} if clave else {})}


@contextmanager
def _abrir(voz: str, metodo: str, ruta: str, cuerpo: dict | None = None, plazo: float = PLAZO) -> Iterator[http.client.HTTPResponse]:
    """La respuesta buena, sin seguir redirecciones: la clave solo va a su sitio. Todo lo que falle sale como ErrorOraculo."""
    nombre, clave = MOTORES[voz].nombre, llaves.valor(voz)
    try:
        partes = urlsplit(llaves.comprobar_direccion(_sitio(voz), bool(clave)))
    except ValueError as e:
        raise ErrorOraculo(str(e)) from None
    try:
        clase = http.client.HTTPSConnection if partes.scheme == "https" else http.client.HTTPConnection
        with closing(clase(partes.hostname, partes.port, timeout=plazo)) as c:
            c.request(metodo, partes.path + ruta, json.dumps(cuerpo) if cuerpo else None, _cabeceras(voz, clave))
            respuesta = c.getresponse()
            if respuesta.status != 200:
                raise _queja(nombre, respuesta.status, _motivo(respuesta.read(20_000), clave), (cuerpo or {}).get("model", ""))
            yield respuesta
    except TimeoutError:
        raise ErrorOraculo(f"{nombre} tarda demasiado en contestar. Prueba otra vez.") from None
    except OSError:
        raise ErrorOraculo(f"No se puede conectar con {nombre}. Mira tu conexión.") from None
    except (http.client.HTTPException, ValueError, LookupError, TypeError, AttributeError):
        raise ErrorOraculo(f"No se entiende lo que contesta {nombre}.") from None


def _motivo(cuerpo: bytes | dict, clave: str) -> str:
    """Lo que dice que ha pasado, sin la clave: hay quien la repite. Cada una lo cuenta a su manera."""
    try:
        dato = json.loads(cuerpo) if isinstance(cuerpo, bytes) else cuerpo
        dato = dato[0] if isinstance(dato, list) else dato
        error = dato.get("error") or dato
        texto = str(error.get("message") or error) if isinstance(error, dict) else str(error)
    except (ValueError, LookupError, AttributeError, RecursionError):
        texto = cuerpo.decode(errors="replace") if isinstance(cuerpo, bytes) else ""
    return limpiar(texto.replace(clave, "••••") if clave else texto, 240)


def _queja(nombre: str, estado: int, dice: str, modelo: str) -> ErrorOraculo:
    if estado == 403:
        porque = "no te deja usarla: puede ser la clave, sus permisos o el saldo"
    elif estado == 401 or estado == 400 and re.search(r"(?i)api[ _-]?key", dice):
        porque = "no te deja entrar. Copia otra vez tu clave en «Personalizar»"
    elif estado in (402, 429):
        porque = "dice que has llegado a tu límite de uso o que no te queda saldo"
    elif estado == 404:
        porque = f"no tiene el modelo «{modelo}». Elige otro en «Personalizar»" if modelo else "no tiene ahí ninguna API. Revisa la dirección"
    elif estado >= 500:
        porque = "tiene problemas ahora mismo. Prueba en un rato"
    else:
        porque = "no ha aceptado la pregunta"
    return ErrorOraculo(f"{nombre} {porque} (HTTP {estado}).{f' Dice: {dice}' if dice else ''}")


def _sucesos(voz: str, ruta: str, cuerpo: dict, callar: threading.Event) -> Iterator[dict]:
    """Cada dato que va mandando mientras habla."""
    suelto, algo = b"", False
    with _abrir(voz, "POST", ruta, cuerpo) as respuesta:
        while not callar.is_set() and (linea := respuesta.readline(1_000_000)):
            if not linea.startswith(b"data:"):
                suelto += linea if len(suelto) < 20_000 else b""
                continue
            if (texto := linea[5:].strip()) == b"[DONE]":
                return
            dato = json.loads(texto)
            if dato.get("error"):
                raise ErrorOraculo(f"{MOTORES[voz].nombre} ha fallado. Dice: {_motivo(dato, llaves.valor(voz))}")
            algo = True
            yield dato
        if not algo and not callar.is_set() and suelto.lstrip()[:1] in (b"{", b"["):  # hay quien falla con un 200 y sin transmitir nada
            raise ErrorOraculo(f"{MOTORES[voz].nombre} no ha contestado. Dice: {_motivo(suelto, llaves.valor(voz))}")


def _como_openai(voz: str) -> Callable[..., Iterator[str]]:
    """Gemini, Grok y muchas más entienden lo mismo que OpenAI: solo cambian el sitio y la clave."""
    def hablar(sistema: str, datos: str, charla: list[str], modelo: str, callar: threading.Event) -> Iterator[str]:
        motor = MOTORES[voz]
        if falta := motor.falta():
            raise ErrorOraculo(falta)
        if not (elegido := modelo or motor.modelo or os.environ.get("EYEOFGOD_IA_MODELO", "").strip()):
            raise ErrorOraculo("Falta decir qué modelo. Escríbelo en «Personalizar».")
        final = None
        for dato in _sucesos(voz, "/chat/completions", {"model": elegido, "messages": [{"role": "system", "content": sistema}, *_en_orden(datos, charla)], "stream": True}, callar):
            for opcion in (dato.get("choices") or [])[:1]:
                if trozo := (opcion.get("delta") or {}).get("content"):
                    yield str(trozo)
                final = opcion.get("finish_reason") or final
        if final == "content_filter":
            raise ErrorOraculo(f"{motor.nombre} no ha querido contestar a eso. Pregúntalo de otra forma.")
        if final == "length":
            yield _CORTADO
    return hablar


_compat = _como_openai("compat")


def _api_directa(cuerpo: dict, callar: threading.Event) -> Iterator[str]:
    """La API de Claude sin su paquete, que casi nadie tiene: con la clave basta."""
    final = None
    for dato in _sucesos("api", "/messages", cuerpo | {"stream": True, "fallbacks": "default"}, callar):
        delta = dato.get("delta") or {}
        if delta.get("type") == "text_delta":
            yield str(delta.get("text", ""))
        final = delta.get("stop_reason") or final
    yield from _al_acabar(final)


def _al_acabar(final: str | None) -> Iterator[str]:
    if final == "refusal":
        raise ErrorOraculo("Claude no ha querido contestar a eso. Pregúntalo de otra forma.")
    if final == "max_tokens":
        yield _CORTADO


def modelos(voz: object) -> list[str]:
    """Los que se pueden usar con esa clave. De paso se sabe si la clave vale."""
    if not isinstance(voz, str) or voz not in llaves.ENTORNO:
        raise ErrorOraculo("Esa IA no usa clave.")
    if not (llaves.direccion() if voz == "compat" else llaves.valor(voz)):
        raise ErrorOraculo(f"Falta tu clave de {MOTORES[voz].nombre}." if voz != "compat" else _falta_compat())
    with _abrir(voz, "GET", "/models?limit=1000" if voz == "api" else "/models", plazo=20) as respuesta:
        nombres = {str(m.get("id") or "").removeprefix("models/") for m in json.loads(respuesta.read(5_000_000))["data"]}
    return sorted(n for n in nombres if gustos.ES_MODELO.fullmatch(n) and len(n) <= gustos.CABEN["modelo"] and not _NO_HABLAN.search(n))[:300]


def _falta_clave(voz: str, donde: str) -> Callable[[], str]:
    return lambda: "" if llaves.valor(voz) else f"Falta tu clave. Se saca en {donde}: pégala en «Personalizar»."


def _falta_compat() -> str:
    return "" if llaves.direccion() else "Falta la dirección de la API. Escríbela en «Personalizar», por ejemplo http://127.0.0.1:1234/v1."


# ---- cuáles hay ---------------------------------------------------------------

_TAPADO = "Va sin contraseñas y con los dominios, direcciones, correos y usuarios cambiados."
MOTORES = {
    "reglas": Motor("Sin IA", "Nada sale de este equipo. Habla con frases hechas a partir del escaneo."),
    "claude": Motor("Claude de este equipo", f"Un resumen del escaneo va a Anthropic con tu cuenta de Claude y gasta de tu plan. {_TAPADO}", _claude,
                    lambda: "" if _donde_claude() else "Falta Claude Code en este equipo. Instálalo y entra con tu cuenta."),
    "api": Motor("Claude con tu clave", f"Un resumen del escaneo va a la API de Anthropic, que se paga aparte. {_TAPADO} Con {MODELO_API}, Anthropic lo guarda 30 días.", _api,
                 lambda: "" if _hay_paquete() or llaves.valor("api") else "Falta tu clave. Se saca en platform.claude.com: pégala en «Personalizar». O entra con «ant auth login», si instalas python-anthropic.",
                 modelo=MODELO_API, donde="platform.claude.com"),
    "gemini": Motor("Gemini", f"Un resumen del escaneo va a Google. {_TAPADO} Con una clave gratis, Google puede leerlo y usarlo para mejorar sus productos; con una de pago, no.",
                    _como_openai("gemini"), _falta_clave("gemini", "aistudio.google.com/apikey"), modelo="gemini-flash-latest", donde="aistudio.google.com/apikey"),
    "grok": Motor("Grok", f"Un resumen del escaneo va a xAI, y se paga aparte. {_TAPADO}", _como_openai("grok"), _falta_clave("grok", "console.x.ai"), modelo="grok-4.7", donde="console.x.ai"),
    "openai": Motor("OpenAI", f"Un resumen del escaneo va a OpenAI, y se paga aparte. {_TAPADO}", _como_openai("openai"), _falta_clave("openai", "platform.openai.com/api-keys"),
                    modelo="gpt-6.3-astra", donde="platform.openai.com/api-keys"),
    "ollama": Motor("Ollama en este equipo", "Nada sale de este equipo: piensa un modelo que tengas en Ollama.", _ollama, tope=40_000),
    "compat": Motor("Otra API", f"Un resumen del escaneo va a la dirección que escribas (Groq, OpenRouter, LM Studio, vLLM…). {_TAPADO}", _compat, _falta_compat, tope=40_000),
}
