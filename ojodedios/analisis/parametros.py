"""Qué parámetros merece la pena probar y para qué."""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, unquote, urlsplit

from ..modelo import AQUI

CLASES = {
    "redireccion": {"next", "url", "redirect", "redirect_uri", "redirect_url", "redir", "return", "returnurl", "return_url", "returnto",
                    "return_to", "goto", "dest", "destination", "continue", "target", "rurl", "forward", "callback", "volver", "destino", "retorno"},
    "ssrf": {"url", "uri", "src", "source", "host", "domain", "site", "feed", "webhook", "callback", "proxy", "fetch", "link", "image_url",
             "imageurl", "img_url", "remote", "endpoint", "api_url", "open", "load", "origen", "enlace"},
    "lfi": {"file", "filename", "filepath", "path", "page", "template", "include", "inc", "dir", "document", "doc", "folder", "root", "pg",
            "style", "layout", "conf", "view", "download", "archivo", "fichero", "plantilla", "ruta", "pagina", "descargar", "documento"},
    "idor": {"id", "uid", "user", "user_id", "userid", "account", "account_id", "order", "order_id", "invoice", "invoice_id", "profile", "number",
             "no", "doc_id", "customer_id", "usuario", "cuenta", "pedido", "factura", "cliente"},
    "sqli": {"id", "sort", "order", "orderby", "order_by", "filter", "where", "column", "field", "table", "category", "cat", "search", "query",
             "from", "sel", "orden", "filtro", "categoria", "buscar"},
    "xss": {"q", "s", "search", "query", "keyword", "lang", "message", "msg", "name", "title", "error", "text", "buscar", "nombre", "mensaje"},
    "rce": {"cmd", "exec", "command", "execute", "ping", "run", "func", "process", "daemon", "jump", "comando"},
    "ssti": {"template", "preview", "name", "content", "activity", "view", "plantilla", "contenido"},
    "depuracion": {"debug", "test", "admin", "dbg", "trace", "env", "config", "root", "grant", "depurar"},
}
_NUMERO = re.compile(r"^\d+$")
_IDENTIFICADOR = re.compile(r"^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,64})$", re.I)

_DOCUMENTO = re.compile(r"\.(?:txt|pdf|log|csv|xml|docx?|xlsx?|md|conf|ini|ya?ml)$", re.I)
_PLANTILLA = re.compile(r"\$\{|\{\w*\}|/:\w+|%7B", re.I)
_HUECO = re.compile(r"\$?(?:\{|%7B)[^/{}?&]*?(?:\}|%7D)|(?<=/):\w+", re.I)
_ESTATICA = re.compile(r"\.(?:png|jpe?g|gif|svg|ico|webp|avif|bmp|css|woff2?|ttf|eot|otf|mp[34]|webm|avi|mov|ogg|wav)$", re.I)
_PALABRAS_PELIGROSAS = {
    "logout", "signout", "logoff", "signoff", "salir", "delete", "remove", "destroy", "borrar", "eliminar", "unsubscribe", "cancel",
    "cancelar", "reset", "restablecer", "reboot", "shutdown", "purge", "drop", "truncate", "disable", "desactivar", "deactivate",
    "revoke", "revocar", "uninstall", "desinstalar",
}
_FRASE_PELIGROSA = re.compile(r"(?:log|sign)[-_]?(?:out|off)\b|cerrar[-_]?sesion")


def es_estatica(url: str) -> bool:
    return _ESTATICA.search(urlsplit(url).path) is not None


def es_peligrosa(url: str) -> bool:
    """¿Abrir este enlace podría cerrar una sesión, borrar algo o cambiar el estado?"""
    partes = urlsplit(url)
    texto = f"{partes.path}?{partes.query}"
    for _ in range(3):  # «/%62orrar» también es /borrar
        texto = unquote(texto)
    texto = texto.lower()
    return bool(_FRASE_PELIGROSA.search(texto) or _PALABRAS_PELIGROSAS & set(re.split(r"[^a-z0-9]+", texto)))


def con_hueco(url: str) -> bool:
    """¿Le falta algo que el código pone al usarla, como en «/pedidos/${id}»?"""
    return _PLANTILLA.search(url) is not None


def rellenar(url: str) -> str:
    """La misma con un 1 en cada hueco. Nada si no tiene, o si lo que falta es el principio de la ruta."""
    partes = urlsplit(url)
    if not con_hueco(url) or con_hueco("/" + partes.path.split("/")[1]):
        return ""
    entera = partes._replace(path=_HUECO.sub("1", partes.path), query=_HUECO.sub("1", partes.query)).geturl()
    return "" if con_hueco(entera) else entera


def es_dato(trozo: str) -> bool:
    """¿Este trozo de una ruta es un número, un identificador o el nombre de un documento?"""
    return molde(trozo) != trozo or _DOCUMENTO.search(trozo) is not None


def molde(trozo: str) -> str:
    return "{n}" if _NUMERO.match(trozo) else "{id}" if _IDENTIFICADOR.match(trozo) else trozo


def clasificar(nombre: str, valor: str) -> list[str]:
    limpio = nombre.lower().removesuffix("[]")
    clases = [clase for clase, nombres in CLASES.items() if limpio in nombres or limpio.replace("-", "_") in nombres]
    if re.match(r"(?i)(?:https?:)?//", valor):
        clases += [c for c in ("redireccion", "ssrf") if c not in clases]
    if molde(valor) != valor and (limpio.endswith("id") or AQUI in limpio) and "idor" not in clases:
        clases.append("idor")
    if re.search(r"\.(?:html?|php|txt|pdf|tpl|xml|ya?ml|log)$", valor, re.I) and "lfi" not in clases or AQUI in limpio and _DOCUMENTO.search(valor):
        clases.append("lfi")
    return clases


def forma(url: str) -> str:
    """Firma común de las URLs que solo cambian en identificadores o valores."""
    partes = urlsplit(url)
    nombres = sorted({k for k, _ in parse_qsl(partes.query, keep_blank_values=True)})
    return f"{partes.scheme}://{partes.netloc.lower()}{'/'.join(map(molde, partes.path.split('/')))}?{'&'.join(nombres)}"
