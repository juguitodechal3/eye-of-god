"""Qué se sabe del objetivo: inventario, hallazgos y su persistencia en disco."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import tempfile
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlsplit

SEVERIDADES = ("critica", "alta", "media", "baja", "info")
CONFIANZAS = ("confirmada", "probable", "revisar")
TODO = "todo el programa"  # activo de los hallazgos que no son de un host concreto

_CONTROLES = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")


def sin_controles(texto: str) -> str:
    """Quita lo invisible: secuencias de terminal, inversiones de sentido, espacios de ancho cero."""
    return _CONTROLES.sub("", texto)


def limpiar(texto: str, maximo: int = 300) -> str:
    """Neutraliza texto que viene del objetivo antes de enseñarlo o guardarlo."""
    texto = sin_controles(re.sub(r"[\r\n\t ]+", " ", str(texto))).strip()
    return texto if len(texto) <= maximo else texto[:maximo - 1] + "…"


def numero(n: int) -> str:
    return f"{n:,}".replace(",", "\u202f") if n > 9999 else str(n)


def cuenta(n: int, uno: str, varios: str) -> str:
    return f"{numero(n)} {uno if n == 1 else varios}"


def reloj(desfase: int) -> str:
    """Cuánto se aparta su hora de la de aquí. Kerberos deja de atender a partir de 5 minutos."""
    if abs(desfase) < 60:
        return "su reloj va bien"
    minutos = round(abs(desfase) / 60)
    cuanto = " ".join(x for x in (f"{minutos // 1440} días" if minutos >= 2880 else "", f"{minutos % 1440 // 60 if minutos >= 2880 else minutos // 60} h", f"{minutos % 60} min") if x and x[:2] != "0 ")
    return f"su reloj va {cuanto} {'adelantado' if desfase > 0 else 'atrasado'}"


def tamano(octetos: int) -> str:
    for unidad, corte in (("GB", 1 << 30), ("MB", 1 << 20), ("KB", 1 << 10)):
        if octetos >= corte:
            return f"{octetos / corte:.1f} {unidad}".replace(".", ",").replace(",0 ", " ")
    return f"{octetos} B"


def enumera(partes: list[str]) -> str:
    return " y ".join(x for x in (", ".join(partes[:-1]), *partes[-1:]) if x)


def enmascarar(secreto: str) -> str:
    if len(secreto) < 12:
        return "•" * len(secreto)
    return f"{secreto[:4]}{'•' * 8}{secreto[-2:]} ({len(secreto)} caracteres)"


def orden_curl(url: str, metodo: str = "GET", cabeceras: dict[str, str] | None = None, cuerpo: str = "") -> str:
    """Orden para reproducir a mano. Todo va entrecomillado: la URL la controla el objetivo."""
    partes = ["curl", "-sk", "-i"]
    if metodo != "GET":
        partes += ["-X", metodo]
    for nombre, valor in (cabeceras or {}).items():
        partes += ["-H", f"{nombre}: {valor}"]
    if cuerpo:
        partes += ["--data-raw", cuerpo]
    if re.search(r"/\.{1,2}(?:/|$)", urlsplit(url).path):
        partes.append("--path-as-is")  # si no, curl quita los «..» y ya no es la misma petición
    return shlex.join([*partes, url])


def para_pegar(*ordenes: list[str]) -> str:
    """Las órdenes que se enseñan para repetirlo, una detrás de otra. Cada trozo va entrecomillado: los nombres los pone el objetivo."""
    return "; ".join(map(shlex.join, ordenes))


AQUI = "{aquí}"  # en un parámetro que va dentro de la ruta, el trozo que se cambia: «/libro/{aquí}»
TU_SERVIDOR = "TU-SERVIDOR"  # lo que sale en las órdenes para repetir donde va uno de quien las repita


_ABRE, _DENTRO, _CONSOLA = "Abre en un navegador", "Abre en un navegador con tu cuenta abierta", "Escribe en su consola"


def para_abrir(url: str, consola: str = "") -> str:
    """Lo que solo se ve en un navegador. Un paso en cada renglón: así lo lee «pasos»."""
    return f"{_ABRE}: {limpiar(url, 1000)}" + (f"\n{_CONSOLA}: {consola}" if consola else "")


def para_subir(pagina: str, fichero: str, contenido: str, orden: str) -> str:
    return f"{para_abrir(pagina)}\nSube el fichero {fichero} con este contenido: {json.dumps(contenido, ensure_ascii=False)}\n{orden}"


_A_MANO = rf"^({_DENTRO}|{_ABRE}|{_CONSOLA}|Sube el fichero (\S{{1,200}}) con este contenido): (.*)"
_ORDEN = r"""(?![\s;])(?:\\[\s\S]|[^\\'";\n]|'[^']*'|"(?:[^"\\]|\\[\s\S])*"|['"\\][\s\S]*)+"""  # hasta un «;» o un renglón que no vayan entre comillas
_PASO = re.compile(f"(?m){_A_MANO}|{_ORDEN}")


class Paso(NamedTuple):
    que: str  # orden, ordenes, abre, abre-dentro, consola o sube
    con: str
    fichero: str = ""


def pasos(reproducir: str) -> list[Paso]:
    """Lo que hay que hacer para repetir un fallo. Las órdenes seguidas van juntas, cada una en su renglón."""
    lista: list[Paso] = []
    for visto in _PASO.finditer(reproducir):
        if visto[1]:
            que = {_ABRE: "abre", _DENTRO: "abre-dentro", _CONSOLA: "consola"}.get(visto[1], "sube")
            lista.append(Paso(que, _sin_comillas(visto[3]) if que == "sube" else visto[3], visto[2] or ""))
        elif lista and lista[-1].que in ("orden", "ordenes"):
            lista[-1] = Paso("ordenes", f"{lista[-1].con}\n{visto[0].rstrip()}")
        else:
            lista.append(Paso("orden", visto[0].rstrip()))
    return lista


def _sin_comillas(contenido: str) -> str:
    """El contenido va escrito en un solo renglón, como en JSON. Aquí vuelve a ser el de verdad."""
    try:
        return str(json.loads(contenido))
    except ValueError:
        return contenido


def cada_orden(con: str) -> list[str]:
    return [visto[0].rstrip() for visto in _PASO.finditer(con)]


def en_cada_orden(reproducir: str, poner: Callable[[str], str]) -> str:
    """Los mismos pasos, con cada orden cambiada por lo que diga «poner»."""
    return _PASO.sub(lambda visto: visto[0] if visto[1] else poner(visto[0]), reproducir)


def habiendo_entrado(reproducir: str) -> str:
    return re.sub(rf"^{_ABRE}:", f"{_DENTRO}:", reproducir)


@dataclass
class Hallazgo:
    tipo: str
    titulo: str
    severidad: str
    confianza: str
    activo: str
    url: str = ""
    parametro: str = ""
    descripcion: str = ""
    evidencia: str = ""
    reproducir: str = ""
    remedio: str = ""
    referencias: list[str] = field(default_factory=list)
    origen: str = "ojo"
    nuevo: bool = False
    fase: str = ""  # la que lo encontró

    def __post_init__(self):
        if self.severidad not in SEVERIDADES or self.confianza not in CONFIANZAS:
            raise ValueError(f"severidad o confianza no válidas: {self.severidad}, {self.confianza}")

    @property
    def id(self) -> str:
        """Igual entre escaneos: no incluye valores de parámetros, solo dónde está el fallo."""
        ruta = "" if AQUI in self.parametro else urlsplit(self.url).path  # con otro número es el mismo fallo
        huella = "|".join((self.tipo, self.activo, ruta, self.parametro))
        return hashlib.sha256(huella.encode()).hexdigest()[:12]

    @property
    def corto(self) -> str:
        """El número con que se le llama en el informe y en la terminal."""
        return self.id[:6]


def _peso(h: Hallazgo) -> tuple:
    return SEVERIDADES.index(h.severidad), CONFIANZAS.index(h.confianza), h.activo, h.tipo, h.url


@dataclass
class Estado:
    programa: str
    inicio: str = field(default_factory=lambda: datetime.now().astimezone().isoformat(timespec="seconds"))
    fin: str = ""
    opciones: dict = field(default_factory=dict)
    raices: dict[str, dict] = field(default_factory=dict)
    subdominios: dict[str, dict] = field(default_factory=dict)
    ips: dict[str, dict] = field(default_factory=dict)
    webs: dict[str, dict] = field(default_factory=dict)
    virtuales: dict[str, str] = field(default_factory=dict)  # nombre que no está en el DNS → IP del alcance que dice tenerlo
    urls: dict[str, list[str]] = field(default_factory=dict)
    parametros: dict[str, dict] = field(default_factory=dict)
    formularios: list[dict] = field(default_factory=list)
    rutas: list[dict] = field(default_factory=list)
    ficheros: list[dict] = field(default_factory=list)  # los de las carpetas que un equipo enseña a cualquiera
    cves: list[dict] = field(default_factory=list)  # por cada producto y versión, todos sus CVE: en el hallazgo solo caben unos pocos
    fases: dict[str, dict] = field(default_factory=dict)
    trozos: list[str] = field(default_factory=list)  # partes acabadas de una fase larga: al continuar no se repiten
    notas: list[str] = field(default_factory=list)
    dejado: list[dict] = field(default_factory=list)  # lo que se ha enviado con formularios y puede seguir escrito en el sitio
    peticiones: int = 0  # las propias
    externas: list[str] = field(default_factory=list)  # programas que además han enviado las suyas
    anterior: str = ""
    hallazgos: dict[str, Hallazgo] = field(default_factory=dict)

    def agregar(self, h: Hallazgo) -> bool:
        """Guarda el hallazgo. Devuelve False si ya se conocía."""
        previo = self.hallazgos.get(h.id)
        if previo is None or CONFIANZAS.index(h.confianza) < CONFIANZAS.index(previo.confianza):
            self.hallazgos[h.id] = h
        return previo is None

    def hecha(self, fase: str) -> bool:
        return self.fases.get(fase, {}).get("estado") == "hecha"

    def ordenados(self) -> list[Hallazgo]:
        return sorted(self.hallazgos.values(), key=_peso)

    def comparar(self, anterior: "Estado") -> None:
        """Marca lo que no aparecía en el escaneo anterior del mismo programa."""
        for coleccion, previa in ((self.subdominios, anterior.subdominios), (self.webs, anterior.webs)):
            for clave, datos in coleccion.items():
                datos["nuevo"] = clave not in previa
        for clave, h in self.hallazgos.items():
            h.nuevo = clave not in anterior.hallazgos

    def a_dict(self) -> dict:
        return asdict(self)

    def guardar(self, ruta: Path) -> None:
        escribir_privado(ruta, json.dumps(self.a_dict(), ensure_ascii=False, indent=1))

    @classmethod
    def cargar(cls, ruta: Path) -> "Estado":
        datos = json.loads(Path(ruta).read_text(encoding="utf-8"))
        hallazgos = {clave: Hallazgo(**h) for clave, h in datos.pop("hallazgos", {}).items()}
        return cls(**datos, hallazgos=hallazgos)


def escribir_privado(ruta: Path, texto: str) -> None:
    """Escritura atómica y legible solo por el usuario: aquí hay fallos sin parchear."""
    ruta = Path(ruta)
    descriptor, temporal = tempfile.mkstemp(".tmp", f".{ruta.name}.", ruta.parent)  # cada vez uno distinto: puede haber dos escribiendo a la vez
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", errors="replace") as f:
            f.write(texto)
        os.replace(temporal, ruta)
    except BaseException:
        os.unlink(temporal)
        raise
