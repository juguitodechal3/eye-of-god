"""Las cookies que pone un sitio y cuáles sirven para saber quién eres."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from email.utils import parsedate_to_datetime

from .firmas import JWT
from .js import entropia

_DE_SESION = re.compile(r"(?i)ses|sid|auth|token|csrf|xsrf|jwt|login|remember|recuerd")
_DE_FORMULARIO = re.compile(r"(?i)csrf|xsrf")
_DE_GUSTOS = re.compile(r"(?i)^(?:_ga|_gid|_gat|_gcl|_fbp|_fbc|_hj|_pk|_clck|_clsk|ajs_|amp_|mp_|optanon|__cf|_cf|cf_|__utm|intercom|hubspot|__hs|didomi|euconsent)|consent|cookie|tema|theme|lang|idioma|locale|country|pais|currency|moneda|visto|seen|banner|utm")


@dataclass(frozen=True)
class Galleta:
    nombre: str
    valor: str
    seguro: bool = False
    solo_http: bool = False
    mismo_sitio: str = ""
    borra: bool = False  # la manda para quitarla
    dominio: str = ""  # si vale también para los subdominios, de cuál

    @property
    def de_sesion(self) -> bool:
        """¿Tocarla cambia quién eres?"""
        return bool(_DE_SESION.search(self.nombre))

    @property
    def identifica(self) -> bool:
        if self.borra or not self.valor or _DE_GUSTOS.search(self.nombre):
            return False
        return self.de_sesion or bool(JWT.match(self.valor)) or (len(self.valor) >= 16 and entropia(self.valor) >= 3.5 and any(c.isdigit() for c in self.valor))

    def le_falta(self, por_https: bool) -> list[str]:
        falta = [] if self.solo_http or _DE_FORMULARIO.search(self.nombre) else ["HttpOnly"]
        falta += ["Secure"] if por_https and not self.seguro else []
        return falta + ([] if self.mismo_sitio else ["SameSite"])


def leer(lineas: Iterable[str]) -> list[Galleta]:
    galletas = []
    for linea in lineas:
        primera, *resto = linea.split(";")
        nombre, igual, valor = primera.partition("=")
        if not igual or not nombre.strip():
            continue
        partes = {k.strip().lower(): v.strip() for k, _, v in (r.partition("=") for r in resto)}
        galletas.append(Galleta(nombre.strip(), valor.strip(), "secure" in partes, "httponly" in partes, partes.get("samesite", "").lower(), _caducada(partes), partes.get("domain", "").strip(".").lower()))
    return galletas


def _caducada(partes: dict[str, str]) -> bool:
    if partes.get("max-age", "1").lstrip("-") == "0" or partes.get("max-age", "").startswith("-"):
        return True
    try:
        return "expires" in partes and parsedate_to_datetime(partes["expires"]).year < 2000
    except (ValueError, TypeError):
        return False
