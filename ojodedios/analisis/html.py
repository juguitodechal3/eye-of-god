"""Extrae de una página lo que interesa para seguir mirando."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urldefrag, urljoin, urlsplit

_TEXTOS_Y_NUMEROS = re.compile(r"""(["'`]).*?\1|\d+""")
_ENLACES = {"a": "href", "area": "href", "iframe": "src", "frame": "src"}


@dataclass
class Pagina:
    titulo: str = ""
    generador: str = ""
    icono: str = ""
    en_linea: str = ""
    enlaces: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    formularios: list[dict] = field(default_factory=list)
    comentarios: list[str] = field(default_factory=list)

    @property
    def codigo(self) -> str:
        """Una huella del JavaScript que lleva, o nada. Dos páginas que solo cambian en un número o un texto tienen la misma."""
        suyo = _TEXTOS_Y_NUMEROS.sub("", self.en_linea[:100_000]).strip()
        return hashlib.sha256(repr((sorted(g.partition("?")[0] for g in self.scripts), suyo)).encode()).hexdigest()[:12] if self.scripts or suyo else ""


class _Lector(HTMLParser):
    def __init__(self, url: str):
        super().__init__(convert_charrefs=True)
        self.url = self.base = url
        self.pagina = Pagina()
        self._formulario: dict | None = None
        self._lista: dict | None = None  # el campo cuyas opciones se están leyendo
        self._opcion = False  # si falta el valor de la primera, que es su texto
        self._boton = False  # si lo que se lee es lo que pone en un botón
        self._dentro = ""
        self._titulo: list[str] = []
        self._codigo: list[str] = []

    def _absoluta(self, enlace: str | None) -> str:
        try:
            url = urldefrag(urljoin(self.base, (enlace or "").strip())).url
            partes = urlsplit(url)
            return url if partes.scheme in ("http", "https") and partes.hostname else ""
        except ValueError:
            return ""

    def _anotar(self, lista: list[str], enlace: str | None) -> None:
        url = self._absoluta(enlace) if enlace else ""
        if url and url not in lista:
            lista.append(url)

    def handle_starttag(self, etiqueta, atributos):
        a = {k: v or "" for k, v in atributos}
        p = self.pagina
        if etiqueta in _ENLACES:
            self._anotar(p.enlaces, a.get(_ENLACES[etiqueta]))
        elif etiqueta == "base" and a.get("href"):
            self.base = self._absoluta(a["href"]) or self.base
        elif etiqueta == "script":
            self._dentro = "script"
            self._anotar(p.scripts, a.get("src"))
        elif etiqueta == "title" and not self._titulo:
            self._dentro = "title"
        elif etiqueta == "meta":
            if a.get("name", "").lower() == "generator":
                p.generador = a.get("content", "").strip()
            elif a.get("http-equiv", "").lower() == "refresh" and "=" in a.get("content", ""):
                self._anotar(p.enlaces, a["content"].split("=", 1)[1].strip("'\" "))
        elif etiqueta == "link" and "icon" in a.get("rel", "").lower().split():
            p.icono = p.icono or self._absoluta(a.get("href"))
        elif etiqueta == "form":
            self._formulario = {"pagina": self.url, "accion": self._absoluta(a.get("action")) if a.get("action") else self.url,
                                "metodo": (a.get("method") or "GET").upper(), "campos": [], "fichero": False, "clave": False, "botones": ""}
            if self._formulario["accion"]:
                p.formularios.append(self._formulario)
            self._boton = False
        if self._formulario is not None and (etiqueta == "button" or a.get("type", "").lower() in ("submit", "image", "button")):
            self._formulario["botones"] += f" {a.get('value', '')} {a.get('alt', '')} {a.get('aria-label', '')}"
            self._boton = etiqueta == "button"
        if etiqueta in ("input", "select", "textarea", "button") and self._formulario is not None and a.get("name"):
            tipo = a.get("type", {"input": "text", "button": "submit"}.get(etiqueta, etiqueta)).lower()
            campo = {"nombre": a["name"], "tipo": tipo, "valor": a.get("value") or a.get("min", "")}
            self._formulario["campos"].append(campo)
            self._formulario["fichero"] |= tipo == "file"
            self._formulario["clave"] |= tipo == "password"
            self._lista = campo if etiqueta == "select" else None
        elif etiqueta == "option" and self._lista is not None and (not self._lista["valor"] or "selected" in a):
            self._lista["valor"] = a.get("value", "")
            self._opcion = "value" not in a

    def handle_endtag(self, etiqueta):
        if etiqueta == self._dentro:
            self._dentro = ""
        if etiqueta == "form":
            self._formulario = None
        if etiqueta in ("form", "button"):
            self._boton = False
        if etiqueta in ("form", "select"):
            self._lista = None

    def handle_data(self, datos):
        if self._dentro == "title":
            self._titulo.append(datos)
        elif self._dentro == "script":
            self._codigo.append(datos)
        elif self._boton and self._formulario is not None:
            self._formulario["botones"] += f" {datos.strip()}"
        elif self._opcion and self._lista is not None:
            self._lista["valor"], self._opcion = datos.strip(), False

    def handle_comment(self, datos):
        if datos.strip():
            self.pagina.comentarios.append(" ".join(datos.split()))


def leer_pagina(html: str, url: str) -> Pagina:
    lector = _Lector(url)
    try:
        lector.feed(html)
        lector.close()
    except (AssertionError, ValueError):
        pass  # HTML imposible: vale lo leído hasta aquí
    lector.pagina.titulo = " ".join("".join(lector._titulo).split())
    lector.pagina.en_linea = "\n".join(lector._codigo)
    return lector.pagina
