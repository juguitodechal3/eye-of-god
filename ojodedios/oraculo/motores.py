"""Quién piensa por el dios: nadie, el programa «claude» de este equipo, la API de Claude u Ollama."""

from __future__ import annotations

import http.client
import importlib.util
import json
import os
import shutil
import tempfile
import threading
from collections.abc import Callable, Iterator
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from .. import externas
from ..modelo import limpiar

OLLAMA = ("127.0.0.1", 11434)
MODELO_API = "claude-opus-5-6"
PLAZO = 300  # segundos para una respuesta entera
_ENTRAR = "Entra con «ant auth login» en una terminal, o define ANTHROPIC_API_KEY, y vuelve a abrir el programa."


class ErrorOraculo(Exception):
    """El dios no puede contestar. El texto dice por qué y qué hacer."""


@dataclass(frozen=True)
class Motor:
    nombre: str
    llega: str  # adónde va lo que se le cuenta
    hablar: Callable[[str, str, list[str], str, threading.Event], Iterator[str]] | None = None
    falta: Callable[[], str] = lambda: ""  # qué hace falta para usarlo; vacío si está listo
    tope: int = 80_000  # letras del escaneo que le caben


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
    import anthropic  # pesa y casi nadie lo tiene: solo se carga si se ha elegido

    turnos = _en_orden(datos, charla)
    turnos[0]["content"] = [{"type": "text", "text": turnos[0]["content"], "cache_control": {"type": "ephemeral"}}]  # lo largo se paga una vez por charla
    try:
        with anthropic.Anthropic(timeout=PLAZO).beta.messages.stream(
                model=modelo or MODELO_API, max_tokens=16_000, system=sistema, messages=turnos, output_config={"effort": "medium"},
                betas=["server-side-fallback-2026-07-01"], fallbacks="default") as corriente:
            for texto in corriente.text_stream:
                if callar.is_set():
                    return
                yield texto
            final = corriente.get_final_message().stop_reason
    except anthropic.RateLimitError:
        raise ErrorOraculo("Has llegado al límite de peticiones de la API de Claude. Espera un poco.") from None
    except (anthropic.AuthenticationError, anthropic.PermissionDeniedError):
        raise ErrorOraculo(f"La API de Claude no te deja entrar. {_ENTRAR}") from None
    except anthropic.APIConnectionError:
        raise ErrorOraculo("No hay conexión con la API de Claude.") from None
    except anthropic.APIError as e:
        raise ErrorOraculo(f"La API de Claude ha fallado. Dice: {limpiar(str(e), 300)}") from None
    except TypeError as e:
        raise ErrorOraculo(f"Falta tu clave de la API de Claude. {_ENTRAR}" if "authentication" in str(e) else "El paquete «anthropic» de este equipo es antiguo: actualízalo.") from None
    except anthropic.AnthropicError:
        raise ErrorOraculo(f"Falta tu clave de la API de Claude. {_ENTRAR}") from None
    if final == "refusal":
        raise ErrorOraculo("Claude no ha querido contestar a eso. Pregúntalo de otra forma.")
    if final == "max_tokens":
        yield "\n\n(Se ha cortado aquí. Pregunta por lo que falta.)"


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
    return json.loads(c.getresponse().read(5_000_000))


# ---- cuáles hay ---------------------------------------------------------------

_TAPADO = "Va sin contraseñas y con los dominios, direcciones, correos y usuarios cambiados."
MOTORES = {
    "reglas": Motor("Sin IA", "Nada sale de este equipo. Habla con frases hechas a partir del escaneo."),
    "claude": Motor("Claude de este equipo", f"Un resumen del escaneo va a Anthropic con tu cuenta de Claude y gasta de tu plan. {_TAPADO}", _claude,
                    lambda: "" if _donde_claude() else "Falta Claude Code en este equipo. Instálalo y entra con tu cuenta."),
    "api": Motor("Claude con tu clave", f"Un resumen del escaneo va a la API de Anthropic, que se paga aparte. {_TAPADO} Con {MODELO_API}, Anthropic lo guarda 30 días.", _api,
                 lambda: "" if _hay_paquete() else "Falta el paquete de Python «anthropic». En Arch se llama python-anthropic."),
    "ollama": Motor("Ollama en este equipo", "Nada sale de este equipo: piensa un modelo que tengas en Ollama.", _ollama, tope=40_000),
}
