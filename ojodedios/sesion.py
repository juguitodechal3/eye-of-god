"""Una cuenta y la sesión que da. Vive solo en memoria: nada de esto se guarda nunca en el disco."""

from __future__ import annotations

import re
import shlex
import threading
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from .alcance import es_ip, es_sufijo_publico
from .analisis.galletas import Galleta, leer
from .modelo import en_cada_orden, habiendo_entrado

if TYPE_CHECKING:
    from .red import Respuesta

LA_TUYA = "LA_DE_TU_CUENTA"  # lo que sale en las órdenes para repetir en lugar de la cookie
TOKEN_CAMBIADO = "TU_TOKEN_CAMBIADO"  # y en lugar de la que hay que retocar

_CABECERA = re.compile(r"[A-Za-z][A-Za-z0-9-]*")
_COOKIES = re.compile(r"[^\s=;,]+=[^;\r\n]*(?:;\s*[^\s=;,]+=[^;\r\n]*)*;?")


@dataclass(frozen=True)
class Cuenta:
    sitio: str  # la página por donde se entra o, si no se sabe, el sitio
    usuario: str = ""
    clave: str = field(default="", repr=False)
    pegado: str = field(default="", repr=False)  # una cookie o una cabecera copiada del navegador


class Sesion:
    """Lo que hay que mandar para seguir dentro. Cada cookie va solo adonde la mandaría un navegador."""

    def __init__(self, nombre: str):
        self.nombre = nombre  # «A», «B»…: así se la llama en el informe
        self.casa = ""  # donde se llega al entrar
        self._galletas: dict[tuple[str, str], tuple[Galleta, bool]] = {}  # (dominio, nombre) → cookie y si vale para sus subdominios
        self._cabeceras: dict[str, tuple[str, str]] = {}  # host → cabecera y valor
        self._cerrojo = threading.Lock()

    def __repr__(self) -> str:
        return f"Sesion({self.nombre!r})"

    @classmethod
    def pegada(cls, nombre: str, url: str, texto: str) -> "Sesion":
        texto = texto.strip()
        if re.search(r"[\x00-\x1f\x7f]", texto) or not texto:
            raise ValueError("tiene que ser una sola línea")
        if re.match(r"(?i)bearer\s+\S", texto):
            texto = f"Authorization: {texto}"
        sesion, host = cls(nombre), urlsplit(url).hostname or ""
        sesion.casa = url
        cabecera, dos_puntos, valor = texto.partition(":")
        if dos_puntos and _CABECERA.fullmatch(cabecera) and cabecera.lower() != "cookie":
            sesion._cabeceras[host] = cabecera, valor.strip()
            return sesion
        texto = valor.strip() if dos_puntos and cabecera.lower() == "cookie" else texto
        if not _COOKIES.fullmatch(texto):
            raise ValueError("no es una cookie («nombre=valor») ni una cabecera («Authorization: Bearer …»)")
        for g in leer(trozo for trozo in texto.split(";") if trozo.strip()):
            sesion._galletas[host, g.nombre] = g, False
        return sesion

    def aprender(self, r: Respuesta) -> None:
        nuevas = leer(r.todas("set-cookie"))
        if not nuevas:
            return
        host = urlsplit(r.url).hostname or ""
        with self._cerrojo:
            for g in nuevas:
                dominio = g.dominio
                if dominio and dominio != host and (es_ip(host) or es_sufijo_publico(dominio) or "." not in dominio or not host.endswith(f".{dominio}")):
                    continue  # un navegador tampoco la aceptaría
                clave = dominio or host, g.nombre
                if g.borra:
                    self._galletas.pop(clave, None)
                else:
                    self._galletas[clave] = g, bool(dominio)

    def cabeceras(self, url: str) -> dict[str, str]:
        partes = urlsplit(url)
        host = partes.hostname or ""
        with self._cerrojo:
            van = [g for (dominio, _), (g, con_subdominios) in self._galletas.items()
                   if (host == dominio or con_subdominios and host.endswith(f".{dominio}")) and (partes.scheme == "https" or not g.seguro)]
            cabeceras = dict([self._cabeceras[host]]) if host in self._cabeceras else {}
        return cabeceras | ({"Cookie": "; ".join(f"{g.nombre}={g.valor}" for g in van)} if van else {})

    @property
    def galletas(self) -> list[Galleta]:
        with self._cerrojo:
            return [g for g, _ in self._galletas.values()]

    @property
    def vacia(self) -> bool:
        return not self._galletas and not self._cabeceras

    def para_el_navegador(self, url: str) -> list[tuple[str, str, str, bool, bool]]:
        """Nombre, valor, dominio, si es segura y si se le esconde a la página, de las que valen para esa dirección."""
        host = urlsplit(url).hostname or ""
        with self._cerrojo:
            return [(g.nombre, g.valor, f".{dominio}" if con_subdominios else dominio, g.seguro, g.solo_http) for (dominio, _), (g, con_subdominios) in self._galletas.items()
                    if host == dominio or con_subdominios and host.endswith(f".{dominio}")]

    def firmados(self) -> list[tuple[str, str]]:
        """(nombre, valor) de lo que podría llevar una firma."""
        with self._cerrojo:
            return [(g.nombre, g.valor) for g, _ in self._galletas.values()] + [(c, v.split()[-1]) for c, v in self._cabeceras.values() if v.split()]

    def cambiando(self, viejo: str, nuevo: str) -> "Sesion":
        """Una copia que lleva otra cosa donde iba ese valor. Lo que le pase a la copia no le pasa a la buena."""
        otra = Sesion(self.nombre)
        otra.casa = self.casa
        with self._cerrojo:
            otra._galletas = {clave: (replace(g, valor=g.valor.replace(viejo, nuevo)), van) for clave, (g, van) in self._galletas.items()}
            otra._cabeceras = {host: (c, v.replace(viejo, nuevo)) for host, (c, v) in self._cabeceras.items()}
        return otra

    def para_repetir(self, reproducir: str, url: str) -> str:
        """Los mismos pasos, con un hueco donde va la sesión de quien los repita."""
        propias = self.cabeceras(url)
        if not propias:
            return reproducir
        huecos = []
        for nombre, valor in propias.items():
            hueco = "; ".join(f"{g.partition('=')[0]}={LA_TUYA}" for g in valor.split("; ")) if nombre == "Cookie" else f"Bearer {LA_TUYA}" if valor.lower().startswith("bearer ") else LA_TUYA
            huecos += ["-H", f"{nombre}: {hueco}"]
        return en_cada_orden(habiendo_entrado(reproducir), lambda o: f"curl {shlex.join(huecos)} {o.removeprefix('curl ')}" if o.startswith("curl ") else o)


def unir(cabeceras: dict[str, str], extra: dict[str, str] | None, propias: dict[str, str]) -> dict[str, str]:
    """Añade la sesión a una petición. Lo que la petición traiga puesto adrede manda sobre lo suyo."""
    for nombre, valor in propias.items():
        if nombre == "Cookie" and cabeceras.get("Cookie"):
            ya = {c.partition("=")[0].strip() for c in cabeceras["Cookie"].split(";")}
            valor = "; ".join([*(c for c in valor.split("; ") if c.partition("=")[0] not in ya), cabeceras["Cookie"]])
        elif extra and nombre in extra:
            continue
        cabeceras[nombre] = valor
    return cabeceras
