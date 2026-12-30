"""Alcance: qué se puede tocar y qué no.

Toda conexión hacia un objetivo pasa antes por esta clase. Las exclusiones
siempre ganan y, ante la duda, la respuesta es «no».
"""

from __future__ import annotations

import ipaddress
import math
import posixpath
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urlsplit

# Un rango mayor que esto no es un objetivo, es barrer internet.
PREFIJO_MINIMO = {4: 20, 6: 116}

SEGUNDO_NIVEL = {"co", "com", "net", "org", "gov", "gob", "gouv", "gub", "edu", "ac", "mil", "nom"}

# Sufijos donde cada subdominio pertenece a alguien distinto.
SUFIJOS_COMPARTIDOS = {
    "or.jp", "ne.jp", "go.jp", "github.io", "gitlab.io", "githubusercontent.com", "herokuapp.com",
    "amazonaws.com", "cloudfront.net", "elasticbeanstalk.com", "azurewebsites.net", "cloudapp.net",
    "cloudapp.azure.com", "azureedge.net", "windows.net", "blob.core.windows.net", "trafficmanager.net",
    "netlify.app", "vercel.app", "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "appspot.com",
    "run.app", "blogspot.com", "wordpress.com", "myshopify.com", "fly.dev", "onrender.com", "surge.sh",
    "ngrok.io", "ngrok-free.app", "zendesk.com", "readthedocs.io", "akamaized.net", "fastly.net",
}

# Finales que no existen en internet: redes de casa o de empresa, y máquinas de práctica.
INTERNOS = {"local", "localdomain", "localhost", "lan", "home", "corp", "internal", "intranet", "private", "htb", "thm", "vl", "hmv", "nyx", "dl"}

_ETIQUETA = re.compile(r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?")
_VARIABLE = re.compile(r"\{[^/{}]*\}|<[^/<>]*>|(?<=/):[A-Za-z_]\w*")  # /users/{id}, /users/<id> y /users/:id
_COMENTARIO = re.compile(r"(^|\s)#.*$")
_PUERTO_POR_ESQUEMA = {"http": 80, "https": 443}


class ErrorAlcance(ValueError):
    """El fichero de alcance no es válido o es peligroso."""


def normalizar_host(host: str | None) -> str | None:
    """Devuelve el host en su forma canónica, o None si no es válido."""
    if not host or not isinstance(host, str):
        return None
    host = host.strip("[]") if host.startswith("[") else host
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    host = host.rstrip(".").lower()
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    if not host or len(host) > 253 or not all(_ETIQUETA.fullmatch(e) for e in host.split(".")):
        return None
    return host


def es_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def es_privada(ip: str) -> bool:
    """De una red de casa, de una oficina o de un laboratorio: no se llega a ella desde internet."""
    return es_ip(ip) and ipaddress.ip_address(ip).is_private


def es_sufijo_publico(dominio: str) -> bool:
    etiquetas = dominio.split(".")
    if len(etiquetas) == 1 or dominio in SUFIJOS_COMPARTIDOS:
        return True
    return len(etiquetas) == 2 and len(etiquetas[1]) == 2 and etiquetas[0] in SEGUNDO_NIVEL


def es_interno(host: str) -> bool:
    """Solo existe dentro de una red: nadie de fuera puede saber nada de él."""
    return "." not in host or host.rpartition(".")[2] in INTERNOS


def dominio_registrable(host: str) -> str:
    """Aproxima el dominio que alguien registró: a.b.acme.com.mx → acme.com.mx."""
    etiquetas = host.split(".")
    for i in range(len(etiquetas) - 1, -1, -1):
        candidato = ".".join(etiquetas[i:])
        if not es_sufijo_publico(candidato):
            return candidato
    return host


def _normalizar_ruta(ruta: str) -> str:
    """Resuelve codificaciones y «..» para que una ruta excluida no se cuele disfrazada."""
    for _ in range(4):
        decodificada = unquote(ruta)
        if decodificada == ruta:
            break
        ruta = decodificada
    ruta = ruta.replace("\\", "/")
    ruta = "/".join(segmento.split(";", 1)[0] for segmento in ruta.split("/"))
    return posixpath.normpath("/" + ruta.lstrip("/"))


def _bajo(ruta: str, prefijo: str) -> bool:
    """¿Es esa ruta o cuelga de ella? Un «*» vale por cualquier cosa."""
    patron = ".*".join(map(re.escape, prefijo.split("*")))
    return re.match(rf"{patron}(/|\Z)", ruta, re.S) is not None


def _ip(valor: str):
    direccion = ipaddress.ip_address(valor)
    return getattr(direccion, "ipv4_mapped", None) or direccion


@dataclass(frozen=True)
class Regla:
    texto: str
    exacto: str | None = None
    patron: re.Pattern | None = None
    red: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None
    puerto: int | None = None
    ruta: str | None = None
    base: str | None = None  # raíz enumerable, solo en comodines

    def casa(self, host: str) -> bool:
        if self.red is not None:
            return es_ip(host) and _ip(host) in self.red
        if self.patron is not None:
            return self.patron.match(host) is not None
        return host == self.exacto


def _leer_regla(texto: str, es_exclusion: bool) -> Regla:
    resto, puerto, ruta = re.sub(r"\*+", "*", texto), None, None
    es_url = "://" in resto
    if es_url:
        esquema, resto = resto.split("://", 1)
        if esquema.lower() not in _PUERTO_POR_ESQUEMA:
            raise ErrorAlcance(f"esquema no admitido en «{texto}» (solo http y https)")
        # Lo vetado con https:// tampoco se toca por http:// ni en otro puerto.
        puerto = None if es_exclusion else _PUERTO_POR_ESQUEMA[esquema.lower()]

    try:
        red = ipaddress.ip_network(resto, strict=False)
    except ValueError:
        red = None
    if red is not None and "/" in resto:
        if not es_exclusion and red.prefixlen < PREFIJO_MINIMO[red.version]:
            raise ErrorAlcance(f"el rango «{texto}» es demasiado grande (máximo /{PREFIJO_MINIMO[red.version]}); divídelo")
        return Regla(texto, red=red, puerto=puerto)

    if "/" in resto:
        resto, ruta = resto.split("/", 1)
        ruta = _VARIABLE.sub("*", _normalizar_ruta(ruta.split("?", 1)[0]))
        ruta = re.sub(r"(/\*?)+\Z", "", ruta) or None  # «/x/*» es «/x» y lo que cuelgue
        if ruta and not es_exclusion and "*" in ruta[:-1]:
            raise ErrorAlcance(f"en «{texto}» el «*» solo puede ir al final: si no, no hay ruta por la que empezar")

    if resto.startswith("["):
        host, _, cola = resto[1:].partition("]")
        cola = cola.lstrip(":")
    elif resto.count(":") == 1:
        host, cola = resto.split(":")
    else:
        host, cola = resto, ""
    if cola:
        if not cola.isdigit() or not 0 < int(cola) < 65536:
            raise ErrorAlcance(f"puerto no válido en «{texto}»")
        puerto = int(cola)

    if _parece_rango(host, "" if es_url else ruta or ""):
        raise ErrorAlcance(f"«{texto}» no es una IP ni un rango válido. Un rango se escribe así: 198.51.100.0/24, sin puerto ni barra final")
    if es_ip(host):
        return Regla(texto, red=ipaddress.ip_network(host), puerto=puerto, ruta=ruta)
    if "*" not in host:
        exacto = normalizar_host(host)
        if exacto is None:
            raise ErrorAlcance(f"«{texto}» no es un dominio, IP ni rango válido")
        return Regla(texto, exacto=exacto, puerto=puerto, ruta=ruta)
    return _leer_comodin(texto, host, puerto, ruta, es_exclusion)


def situar(virtuales: dict[str, str], host: str) -> str:
    """IP de un nombre que el DNS no conoce, o vacío. «*.x» vale por todo lo que haya debajo de x."""
    if not virtuales:
        return ""
    etiquetas = host.split(".")
    return virtuales.get(host) or next((virtuales[z] for i in range(1, len(etiquetas)) if (z := f"*.{'.'.join(etiquetas[i:])}") in virtuales), "")


def _parece_rango(host: str, ruta: str) -> bool:
    """Rangos mal escritos que, si no, pasarían por un nombre o por la ruta de una sola IP."""
    if es_ip(host):
        return ruta[1:2].isdigit()
    final = host.rstrip(".").rsplit(".", 1)[-1]
    return "." in host and host[0].isdigit() and not any(c.isalpha() for c in final)


def _se_cruzan(una: Regla, otra: Regla) -> bool:
    """¿Puede haber un nombre que cumpla las dos?"""
    if una.exacto or otra.exacto:
        return otra.casa(una.exacto) if una.exacto else una.casa(otra.exacto)
    return bool(una.base and otra.base) and (f".{una.base}".endswith(f".{otra.base}") or f".{otra.base}".endswith(f".{una.base}"))


def _leer_comodin(texto: str, host: str, puerto, ruta, es_exclusion: bool) -> Regla:
    etiquetas = host.rstrip(".").split(".")
    ultimo = max(i for i, e in enumerate(etiquetas) if "*" in e)
    base = normalizar_host(".".join(etiquetas[ultimo + 1:]))
    if base is None or (es_sufijo_publico(base) and not es_exclusion):
        raise ErrorAlcance(f"«{texto}» abarca dominios de terceros; concreta el dominio del programa")
    partes = []
    for i, etiqueta in enumerate(etiquetas):
        if etiqueta == "*" and i == 0:
            partes.append(r"(?:[a-z0-9_-]+\.)*[a-z0-9_-]+")
        else:
            partes.append(re.escape(etiqueta.lower()).replace(r"\*", "[a-z0-9_-]*"))
    return Regla(texto, patron=re.compile(r"\.".join(partes) + r"\Z"), puerto=puerto, ruta=ruta, base=base)


class Alcance:
    def __init__(self):
        self.programa = ""
        self.autorizacion = ""
        self.agente = ""
        self.ritmo: float | None = None
        self.cabeceras: dict[str, str] = {}
        self.incluye: list[Regla] = []
        self.excluye: list[Regla] = []
        self.virtuales: dict[str, str] = {}  # nombre → IP del alcance que dice tenerlo; lo llena el escaneo
        self.texto = ""

    # ---- lectura -----------------------------------------------------------

    @classmethod
    def leer(cls, ruta: str | Path) -> "Alcance":
        try:
            texto = Path(ruta).read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as e:
            raise ErrorAlcance(f"no puedo leer {ruta}: {e}") from e
        return cls.de_texto(texto)

    @classmethod
    def de_texto(cls, texto: str) -> "Alcance":
        alcance = cls()
        alcance.texto = texto
        for numero, linea in enumerate(texto.splitlines(), 1):
            linea = _COMENTARIO.sub("", linea).strip()
            if not linea:
                continue
            try:
                if linea.startswith("@"):
                    alcance._directiva(linea[1:])
                elif linea.startswith("!"):
                    alcance.excluye.append(_leer_regla(linea[1:].strip(), es_exclusion=True))
                else:
                    alcance.incluye.append(_leer_regla(linea, es_exclusion=False))
            except ErrorAlcance as e:
                raise ErrorAlcance(f"línea {numero}: {e}") from None
        if not alcance.incluye:
            raise ErrorAlcance("el alcance no incluye ningún objetivo")
        return alcance

    def _directiva(self, texto: str) -> None:
        nombre, separador, valor = texto.partition(":")
        nombre, valor = nombre.strip().lower(), valor.strip()
        if not separador or not valor:
            raise ErrorAlcance(f"la directiva «@{nombre}» necesita un valor: «@{nombre}: …»")
        if nombre == "programa":
            self.programa = valor
        elif nombre in ("autorizacion", "autorización"):
            self.autorizacion = valor
        elif nombre == "agente":
            self.agente = valor
        elif nombre == "cabecera":
            clave, dos_puntos, contenido = valor.partition(":")
            if not dos_puntos or not re.fullmatch(r"[A-Za-z0-9-]+", clave.strip()):
                raise ErrorAlcance("escribe la cabecera como «@cabecera: Nombre: valor»")
            self.cabeceras[clave.strip()] = contenido.strip()
        elif nombre == "ritmo":
            try:
                self.ritmo = float(valor)
            except ValueError:
                self.ritmo = 0
            if not math.isfinite(self.ritmo) or self.ritmo <= 0:
                raise ErrorAlcance("«@ritmo» son peticiones por segundo, por ejemplo «@ritmo: 5»")
        else:
            raise ErrorAlcance(f"no conozco la directiva «@{nombre}»")

    # ---- decisiones --------------------------------------------------------

    def ip_de(self, host: str) -> str:
        """IP del alcance que sirve este nombre, si lo dice ella y no el DNS."""
        return situar(self.virtuales, host)

    def _identidades(self, host: str) -> tuple[str, ...]:
        """Un nombre que solo vive en una IP del alcance hereda lo que se diga de ella, para bien y para mal."""
        ip = self.ip_de(host)
        return (host, ip) if ip else (host,)

    def veta(self, host: str) -> bool:
        """¿Hay una exclusión que deja fuera este host entero?"""
        return any(r.puerto is None and r.ruta is None and r.casa(host) for r in self.excluye)

    def permite(self, host: str | None, puerto: int | None = None, ruta: str | None = None) -> bool:
        host = normalizar_host(host)
        if host is None:
            return False
        ruta = _normalizar_ruta(ruta) if ruta is not None else None
        quien = self._identidades(host)
        for r in self.excluye:
            if not any(map(r.casa, quien)) or (r.puerto is not None and r.puerto != puerto):
                continue
            if r.ruta is None or (ruta is not None and _bajo(ruta.lower(), r.ruta.lower())):
                return False
        for r in self.incluye:
            if not any(map(r.casa, quien)) or (r.puerto is not None and puerto is not None and r.puerto != puerto):
                continue
            if r.ruta is None or ruta is None or _bajo(ruta, r.ruta):
                return True
        return False

    def permite_url(self, url: str) -> bool:
        # Una «\\» en el host hace que cada programa entienda un destino distinto.
        if re.search(r"[\s\x00-\x1f\x7f]", url) or "\\" in "/".join(url.split("/", 3)[:3]):
            return False
        try:
            partes = urlsplit(url)
            puerto = partes.port or _PUERTO_POR_ESQUEMA[partes.scheme]
        except (ValueError, KeyError):
            return False
        return self.permite(partes.hostname, puerto, partes.path or "/")

    def permite_ip(self, ip: str, puerto: int | None = None) -> bool:
        """¿Se puede conectar a esta IP, y a ese puerto, porque un nombre del alcance resuelve a ella?

        Las direcciones internas exigen estar escritas en el alcance: un registro
        DNS del objetivo no debe poder apuntarnos a nuestra propia red.
        """
        direccion = _ip(ip)
        if any(r.red is not None and r.ruta is None and r.puerto in (None, puerto) and direccion in r.red for r in self.excluye):
            return False
        if any(r.red is not None and direccion in r.red for r in self.incluye):
            return True
        return direccion.is_global and not direccion.is_multicast

    def limita_rutas(self, host: str, puerto: int) -> bool:
        """¿Hay rutas de este sitio que no se pueden pedir?"""
        quien = self._identidades(host)

        def afecta(r: Regla) -> bool:
            return r.puerto in (None, puerto) and any(map(r.casa, quien))
        return any(r.ruta and afecta(r) for r in self.excluye) or not any(r.ruta is None and afecta(r) for r in self.incluye)

    def sin_efecto(self) -> list[str]:
        """Exclusiones que no quitan nada de lo incluido: a menudo, una errata."""
        return [r.texto for r in self.excluye if r.red is None and not any(_se_cruzan(r, i) for i in self.incluye)]

    # ---- semillas para el reconocimiento -----------------------------------

    def raices(self) -> list[str]:
        """Dominios bajo los que tiene sentido buscar subdominios."""
        bases = sorted({r.base for r in self.incluye if r.base}, key=lambda b: (b.count("."), b))
        raices: list[str] = []
        for base in bases:
            if not any(base == otra or base.endswith("." + otra) for otra in raices):
                raices.append(base)
        return raices

    def zonas(self) -> list[str]:
        """Dominios cuyos nombres interesan si aparecen en un texto: las raíces y los que solo viven en una IP del alcance."""
        return list(dict.fromkeys([*self.raices(), *(z[2:] for z in self.virtuales if z.startswith("*."))]))

    def hosts_fijos(self) -> list[str]:
        vistos = dict.fromkeys(r.exacto for r in self.incluye if r.exacto)
        return [h for h in vistos if self.permite(h)]

    def ruta_inicial(self, host: str, puerto: int) -> str:
        """«/», salvo que el programa solo autorice una ruta concreta."""
        if self.permite(host, puerto, "/"):
            return "/"
        rutas = (r.ruta.rstrip("*") for r in self.incluye if r.ruta and any(map(r.casa, self._identidades(host))))
        return next((ruta for ruta in rutas if self.permite(host, puerto, ruta)), "/")

    def redes(self) -> list:
        return [r.red for r in self.incluye if r.red is not None]

    def puertos_declarados(self, host: str) -> set[int]:
        return {r.puerto for r in self.incluye if r.puerto is not None and any(map(r.casa, self._identidades(host)))}
