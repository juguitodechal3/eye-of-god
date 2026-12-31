"""Elige las plantillas de nuclei que se pasan: las que miran, no las que tocan.

Las escriben terceros y muchas demuestran el fallo provocándolo: crean un usuario, suben un
fichero, borran algo. Se descartan por lo que dicen de sí mismas (etiquetas y nombre) y por lo
que hacen (métodos, cuerpos y módulos). Ante la duda, fuera: perder una entre miles cuesta poco.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

PAQUETE = [Path("/usr/share/nuclei-templates"), Path("/usr/local/share/nuclei-templates")]
CARPETAS = ("http", "network", "javascript", "ssl")  # «dns» ya lo mira la fase de nombres
ETIQUETAS = ("dos", "fuzz", "intrusive", "instrusive", "bruteforce", "default-login", "credential-stuffing", "local", "authenticated",
             "phishing", "c2", "honeypot")  # estas tres buscan páginas falsas, servidores de virus y cebos, no fallos
PARA_TOCAR = tuple(e for e in ETIQUETAS if e not in ("intrusive", "instrusive"))  # las que ni pidiéndolo
ATACADAS = {"kev", "vkev"}  # consta que ya se usan contra alguien
# Lo que ya cuentan otras fases: cabeceras, certificado, tecnologías y versiones.
REPETIDAS = {"http-missing-security-headers", "missing-cookie-samesite-strict", "self-signed-ssl", "expired-ssl", "mismatched-ssl-certificate",
             "untrusted-root-certificate", "deprecated-tls", "tls-version", "ssl-dns-names", "ssl-issuer", "wildcard-tls", "tech-detect", "favicon-detect",
             "waf-detect", "global-waf-detect", "nginx-version", "apache-detect", "php-detect", "openssh-detect", "robots-txt", "robots-txt-endpoint", "options-method", "form-detection",
             "nginx-eol", "apache-httpd-eol", "php-eol"}
# Lo que dicen no sirve para saber si algo está mal: adornos, costumbres y avisos legales.
SIN_INTERES = {"addeventlistener-detect", "crypto-address-detect", "old-copyright", "google-floc-disabled", "dnt-policy-detect", "gpc-json", "x-recruiting-header", "deprecated-feature-policy",
               "onion-website-supported", "trust-center-detect", "torrent-website-detect", "discord-invite-detect", "keybase-domain-owwnership-verification", "nostr-json-exposure"}
MODULOS = {"net", "bytes", "smb", "ldap", "mysql", "mssql", "postgres", "oracle", "rdp", "vnc", "rsync", "smtp"}  # comprobado que usan el proxy; «ssh» y «redis», no

_METODOS = r"(?:PUT|DELETE|PATCH|MOVE|COPY|MKCOL|PROPPATCH)"
_ESCRIBE_POR_METODO = re.compile(rf"""(?m)^\s*(?:-\s*)?method:\s*["']?{_METODOS}\b|^[\s|"'+-]*{_METODOS} \S+ HTTP/""")
_ESCRIBE_EN_EL_CUERPO = re.compile(r"""(?ix)
    content-disposition:[^\n]*filename | file_put_contents | \bfwrite\b | --post-file | @/etc/(?:passwd|shadow)
  | (?:>|%3e){1,2} (?:\s|%20|\+)* (?:/(?:var|tmp|usr|opt|etc|home|www|dev/shm)/ | \.\./)
  | \b(?:touch|mkdir|rm)(?:\s|%20|\+|\$\{?IFS\}?)+[-./\w{]""")
_ESCRIBE_EN_OTROS = re.compile(r"(?i)\b(?:STOR|DELE|MKD|RMD|RNFR|CPFR|CONFIG SET|SLAVEOF|FLUSHALL|INSERT INTO|DROP TABLE|CREATE (?:OR REPLACE )?(?:FUNCTION|TABLE|USER|DATABASE|ROLE))\b")
_ANUNCIA = re.compile(r"(?i)\b(?:upload|delet|remov|creat|reset|writ|overwrit|stored|persistent|privilege|modif|activat|deactivat|shutdown|reboot|restart)")
_ANUNCIA_CON_POST = re.compile(rf"{_ANUNCIA.pattern}|\b(?:regist|takeover|install|updat|chang)")
_ANUNCIA_SIEMPRE = re.compile(r"(?i)\bfile write\b")
_ROMPE = re.compile(r"(?i)\b(?:delet|remov|deactivat|shutdown|reboot|restart|reset|overwrit|wip(?:e|ing)|crash|denial|takeover)")
_ROMPE_LO_QUE_HAY = re.compile(r"(?i)\brm(?:\s|%20|\+|\$\{?IFS\}?)+-\w*[rf]|\b(?:RMD|RNFR|FLUSHALL|FLUSHDB|SLAVEOF|REPLICAOF|CONFIG SET|DROP (?:TABLE|DATABASE))\b|\b(?:shutdown|reboot|mkfs)\b")
_BORRA = re.compile(r"""(?m)^\s*(?:-\s*)?method:\s*["']?DELETE\b|^[\s|"'+-]*DELETE \S+ HTTP/|\bDELE\b""")
_PONE = re.compile(r"\b(?:PUT|POST|MKCOL|STOR)\b")
_PUERTO = re.compile(r"""(?im)^\s*(?:-\s*)?port:\s*["']?(\d[\d, ]*)|\{\{Host(?:name)?\}\}:(\d+)""")
_CON_PARAMETROS = re.compile(r"(?m)(?:\{\{(?:BaseURL|RootURL)\}\}|\bGET /)[^\s\"']*\?")


def carpeta(version: str, paquete: Iterable[Path]) -> Path | None:
    """Dónde hay plantillas: en la carpeta que nuclei dice usar o, si está vacía, en la del paquete de la distribución."""
    dicha = re.search(r"\((/[^)]+)\)", version)
    return next((c for c in [*([Path(dicha[1])] if dicha else []), *paquete] if any((c / "http").rglob("*.yaml"))), None)


@dataclass(frozen=True)
class Plantilla:
    ruta: Path
    ident: str
    etiquetas: frozenset[str]
    grave: bool  # crítica, alta o ya usada en ataques
    puertos: frozenset[int]  # los que trae escritos si habla con un servicio que no es una web


def elegir(raiz: Path, tocan: bool = False) -> list[Plantilla]:
    """Las que solo miran o, si se pide, las que cambian algo sin romper nada."""
    elegidas, vale = [], _toca if tocan else _solo_mira
    for tipo in CARPETAS:
        for donde, _, ficheros in os.walk(raiz / tipo):
            for nombre in ficheros:
                if nombre.endswith(".yaml"):
                    fichero = Path(donde, nombre)
                    texto = fichero.read_text(encoding="utf-8", errors="replace")
                    if vale(texto, tipo):
                        elegidas.append(_leer(fichero, texto, tipo))
    return sorted(elegidas, key=lambda p: p.ruta)


def _leer(ruta: Path, texto: str, tipo: str) -> Plantilla:
    ident, informacion, cuerpo = _partes(texto)
    etiquetas = _etiquetas(informacion)
    puertos = {int(p) for m in _PUERTO.finditer(cuerpo) for p in re.findall(r"\d+", m[1] or m[2])} if tipo in ("network", "javascript") else ()
    return Plantilla(ruta, ident, etiquetas, bool(_campo(informacion, "severity").strip() in ("critical", "high") or etiquetas & ATACADAS), frozenset(puertos))


def _partes(texto: str) -> tuple[str, str, str]:
    """Identificador, lo que dice de sí misma y lo que hace. Tres vacíos si no es una plantilla."""
    ident = re.match(r"\s*(?:#[^\n]*\n\s*)*id:[ \t]*(\S+)", texto)
    cuerpo = re.search(r"(?m)^(?!id:|info:)[a-z][\w-]*:", texto)
    return (ident[1], texto[:cuerpo.start()], texto[cuerpo.start():]) if ident and cuerpo else ("", "", "")


def _etiquetas(informacion: str) -> frozenset[str]:
    return frozenset(re.split(r"[\s,\"'\[\]]+", _campo(informacion, "tags"))) - {""}


def _se_puede_vigilar(ident: str, informacion: str, cuerpo: str, vetadas: tuple[str, ...]) -> bool:
    return (bool(ident) and ident not in REPETIDAS | SIN_INTERES and not _etiquetas(informacion) & set(vetadas) and "self-contained: true" not in cuerpo
            and not set(re.findall(r"""require\(["']nuclei/(\w+)["']\)""", cuerpo)) - MODULOS)


def _toca(texto: str, tipo: str) -> bool:
    """Suben, crean o escriben, pero no borran, ni apagan, ni cambian claves. Solo borran si es lo que antes han puesto."""
    ident, informacion, cuerpo = _partes(texto)
    return (_se_puede_vigilar(ident, informacion, cuerpo, PARA_TOCAR) and not _solo_mira(texto, tipo) and not _ROMPE.search(_campo(informacion, "name"))
            and not _ROMPE_LO_QUE_HAY.search(cuerpo) and (not _BORRA.search(cuerpo) or bool(_PONE.search(cuerpo))))


def _solo_mira(texto: str, tipo: str) -> bool:
    ident, informacion, cuerpo = _partes(texto)
    if not _se_puede_vigilar(ident, informacion, cuerpo, ETIQUETAS):
        return False
    if _ESCRIBE_POR_METODO.search(cuerpo) or _ESCRIBE_EN_EL_CUERPO.search(cuerpo):
        return False
    if tipo != "http":
        return not _ESCRIBE_EN_OTROS.search(cuerpo)
    nombre = _campo(informacion, "name")
    return not (_ANUNCIA_SIEMPRE.search(nombre)
                or "POST" in cuerpo and _ANUNCIA_CON_POST.search(nombre)
                or _ANUNCIA.search(nombre) and _CON_PARAMETROS.search(cuerpo))


def _campo(informacion: str, nombre: str) -> str:
    linea = re.search(rf"(?m)^\s+{nombre}:(.*)$", informacion)
    return linea[1] if linea else ""
