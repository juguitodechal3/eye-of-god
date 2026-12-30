"""Una petición con parámetros que se puede repetir cambiando uno: sale de un enlace o de un formulario."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, replace
from urllib.parse import parse_qsl, unquote, unquote_plus, urlencode, urlsplit

from ..modelo import AQUI, orden_curl
from .parametros import con_hueco, es_dato, es_estatica, es_peligrosa, molde
from ..red import Respuesta

DE_FORMULARIO = {"Content-Type": "application/x-www-form-urlencoded"}
RELLENO = {"number": "1", "range": "1", "email": "ojo@ojo.example", "url": "https://ojo.example/", "tel": "600000000", "date": "2026-01-01", "month": "2026-01",
           "week": "2026-W01", "time": "10:00", "datetime-local": "2026-01-01T10:00", "color": "#000000", "checkbox": "on", "radio": "on", "hidden": "", "submit": ""}
HERMANAS = 4  # con menos, «/ayuda/pagos» y «/ayuda/envios» son páginas sueltas, no fichas de una lista
_NO_SE_MANDAN = {"button", "reset", "image"}
_POR_NOMBRE = ((re.compile(r"(?i)mail|correo"), RELLENO["email"]), (re.compile(r"(?i)phone|telefono|tel$|movil|mobile"), RELLENO["tel"]), (re.compile(r"(?i)^(?:web|website|url|sitio|homepage)$"), RELLENO["url"]))
_DE_TEXTO = {"text", "textarea", "search"}
# Lo que no se debe enviar por probar: dinero, cuentas, avisos a otras personas y mandos del servidor. En español y en inglés.
_SERIO = re.compile(
    r"(?i)pag(?:o|ar|os)\b|\bpay|checkout|compra|\bbuy|purchas|\border\b|pedido|carrito|\bcart\b|tarjeta|\bcard|\bcvv|\bcvc|iban|\bamount|importe|transfer|donat|donar|subscri|suscri|factura|invoice|billing|refund|reembols"
    r"|delet|remov|borra|elimin|destroy|unsubscri|\bbaja\b|cancel|\bban\b|block|bloque|revo[kc]|reset|restablec|restart|reboot|reinici|shutdown|apaga|purge|vaciar|\bclear|\bdrop\b|install|upgrade|actualizar|migrat|backup|restore|deploy|exec"
    r"|log.?(?:out|off)|sign.?(?:out|off)|cerrar.sesi|\bsalir|contrase|passw|\bclave|\bpin\b|\botp\b|2fa|\bmfa|(?:change|cambiar|update|nuevo|new).{0,12}(?:e?mail|correo)|settings|ajustes|preferenc|configura|\bconfig"
    r"|invit|share|compartir|send.?(?:mail|sms)|report|denunci|vot[ea]|\bsign.?up|regist|crear.cuenta|create.account|permis|\brole|\badmin")


@dataclass(frozen=True)
class Punto:
    url: str
    cuerpo: str | None = None  # los datos de un formulario que se envía; sin ellos, todo va en la dirección
    pagina: str = ""  # donde está ese formulario
    ocultos_de_fabrica: tuple[tuple[str, str], ...] = ()  # sus campos ocultos: cada visita trae otros
    de_texto: tuple[str, ...] = ()  # donde una persona escribiría lo que quisiera
    trozo: int = 0  # si el dato va dentro de la ruta, cuál de sus trozos es

    @property
    def metodo(self) -> str:
        return "GET" if self.cuerpo is None else "POST"

    @property
    def ocultos(self) -> set[str]:
        return {n for n, _ in self.ocultos_de_fabrica}

    @property
    def parametros(self) -> list[tuple[str, str]]:
        if self.trozo:
            trozos = urlsplit(self.url).path.split("/")
            return [("/".join(AQUI if i == self.trozo else molde(t) for i, t in enumerate(trozos)), unquote(trozos[self.trozo]))]
        return parse_qsl(urlsplit(self.url).query if self.cuerpo is None else self.cuerpo, keep_blank_values=True)

    def con(self, nombre: str, valor: str, otro_nombre: str = "") -> "Punto":
        """El mismo, con otro valor en un parámetro y, si se pide, llamándolo de otra forma. Los dos llegan ya codificados."""
        if self.cuerpo is not None:
            return replace(self, cuerpo=_cambiar(self.cuerpo, nombre, valor, otro_nombre))
        partes = urlsplit(self.url)
        if self.trozo:
            trozos = partes.path.split("/")
            trozos[self.trozo] = valor
            return replace(self, url=partes._replace(path="/".join(trozos)).geturl())
        return replace(self, url=partes._replace(query=_cambiar(partes.query, nombre, valor, otro_nombre)).geturl())

    def pedir(self, ctx, cabeceras: dict[str, str] | None = None, **opciones) -> Respuesta | None:
        if self.cuerpo is None:
            return ctx.pedir(self.url, cabeceras=cabeceras, **opciones)
        from ..fases.envios import enviar  # lleva la cuenta de lo que se envía
        return enviar(ctx, self, cabeceras, **opciones)

    def curl(self) -> str:
        return orden_curl(self.url, self.metodo, cuerpo=self.cuerpo or "")


def _cambiar(datos: str, nombre: str, valor: str, otro_nombre: str) -> str:
    """Lo que no se cambia viaja tal como estaba escrito."""
    pares, esta = [], False
    for trozo in datos.split("&") if datos else []:
        clave = trozo.split("=", 1)[0]
        propia = unquote_plus(clave) == nombre
        pares.append(f"{otro_nombre or clave}={valor}" if propia else trozo)
        esta |= propia
    return "&".join(pares if esta else [*pares, f"{f'{otro_nombre}=' if otro_nombre else urlencode({nombre: ''})}{valor}"])


def de_rutas(urls: Iterable[str]) -> list[Punto]:
    """Los trozos de una ruta que parecen un dato: números, identificadores, documentos y lo que cambia entre páginas hermanas."""
    por_nombre: dict[tuple[str, str], dict[str, Punto]] = {}
    for url in sorted(urls):
        partes = urlsplit(url)
        if es_estatica(url) or es_peligrosa(url) or con_hueco(partes.path):
            continue
        for i, trozo in enumerate(partes.path.split("/")):
            if trozo:
                punto = Punto(url, trozo=i)
                por_nombre.setdefault((partes.netloc, punto.parametros[0][0]), {}).setdefault(trozo, punto)
    datos = {clave: p for clave, hermanas in por_nombre.items() if (p := next((p for t, p in hermanas.items() if es_dato(t)), None))}
    nombres = [next(iter(h.values())) for clave, h in por_nombre.items() if clave not in datos and len(h) >= HERMANAS]
    return [*datos.values(), *(p for p in nombres if p.trozo > 1)]


def se_puede_enviar(formulario: dict) -> bool:
    """¿Es de los de escribir algo y ya está? Ante la duda, no."""
    if formulario["metodo"] != "POST" or formulario["fichero"] or formulario["clave"] or es_peligrosa(formulario["accion"]):
        return False
    dice = [unquote_plus(urlsplit(formulario["accion"]).path), unquote_plus(urlsplit(formulario["pagina"]).path), formulario.get("botones", ""), *(c["nombre"] for c in formulario["campos"])]
    return not any(_SERIO.search(re.sub(r"[_/.-]+|(?<=[a-z])(?=[A-Z])", " ", d)) for d in dice)


def _relleno(campo: dict) -> str:
    return next((valor for patron, valor in _POR_NOMBRE if campo["tipo"] == "text" and patron.search(campo["nombre"])), RELLENO.get(campo["tipo"], "ojo"))


def de_formulario(formulario: dict) -> Punto | None:
    """Lo que mandaría un navegador si alguien lo rellenara. Nada si no hay qué mandar o pide un fichero."""
    if formulario["fichero"] or formulario["metodo"] not in ("GET", "POST"):
        return None
    pares, una_vez = [], set()
    for campo in formulario["campos"]:
        if campo["tipo"] in _NO_SE_MANDAN:
            continue
        if (unico := {"submit": "submit", "radio": f"radio {campo['nombre']}"}.get(campo["tipo"])) in una_vez:
            continue  # solo se pulsa un botón y solo se marca una de las opciones
        if unico:
            una_vez.add(unico)
        pares.append((campo["nombre"], campo["valor"] or _relleno(campo)))
    if not pares:
        return None
    if formulario["metodo"] == "POST":
        campos, valores = formulario["campos"], dict(pares)
        return Punto(formulario["accion"], urlencode(pares), formulario["pagina"], tuple((c["nombre"], valores[c["nombre"]]) for c in campos if c["tipo"] == "hidden" and c["nombre"] in valores),
                     tuple(dict.fromkeys(c["nombre"] for c in campos if c["tipo"] in _DE_TEXTO and _relleno(c) == "ojo")))
    return Punto(urlsplit(formulario["accion"])._replace(query=urlencode(pares)).geturl())
