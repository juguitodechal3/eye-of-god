"""Contraseñas que alguien dejó escritas donde no debía: en una descripción, en los argumentos de un programa…"""

from __future__ import annotations

import re
from collections.abc import Callable

from ..modelo import enmascarar

_NOMBRE = re.compile(r"(?i)(?<![a-z])(?:pass(?:word|wd|phrase|code)?|pwd|pw|contrase[nñ]as?|claves?|credencial(?:es)?|credentials?|creds?|secret[oa]?s?)(?![a-z])")
_EN_ORDEN = re.compile(r"(?<!\S)(?:-p(?!ort|id|ath|refix|roxy|rofile|lugin|rocess|ropert)|--?pass(?:w(?:or)?d)?[= ]|--?pw[= ]|/p(?:ass(?:word)?)?:|-P\s+|(?:PGPASSWORD|MYSQL_PWD|SSHPASS)=)(\S{4,64})")
_EN_URL = re.compile(r"\b[a-z][a-z0-9+.-]{0,20}://[^\s/:@]{1,200}:([^\s/@]{3,64})@", re.I)
_CORRIENTES = re.compile(r"(?i)(?:requir|option|never|expire|reset|chang|none|null|unknown|disabl|enabl|nunca|caduc|obligat|cambi|policy|manager|protect|usuario|account|cuenta)")


def _parece(valor: str, dicha: bool) -> bool:
    """Con letras y con números. Justo detrás de «clave:» vale cualquier cosa que no sea una palabra corriente."""
    if len(valor) < 5 or not re.search(r"[^\W\d_]", valor) or _CORRIENTES.match(valor) or re.match(r"(?i)https?://|[\w.+-]+@[\w-]+\.|[\\/]", valor):
        return False
    return dicha or bool(re.search(r"\d", valor))


def _dicha_en(resto: str) -> str:
    """La que haya en lo que sigue a la palabra «contraseña», sin pasar de esa frase."""
    dicha = False
    for trozo in re.findall(r"[^\s\"'<>]+", resto[:90])[:7]:
        valor = trozo.lstrip(":=")
        dicha = dicha or valor != trozo
        if _parece(valor.rstrip(".,;)"), dicha):
            return valor.rstrip(".,;)")
        if valor.endswith("."):
            break
        dicha = trozo.endswith((":", "=")) or valor.lower() in ("is", "es")
    return ""


def contrasenas(texto: str) -> list[str]:
    """Lo que parece una contraseña dentro de un texto libre."""
    vistas = [m[1] for patron in (_EN_ORDEN, _EN_URL) for m in patron.finditer(texto) if not m[1].isdigit() and not m[1].startswith(("/", "-", "$"))]
    vistas += [_dicha_en(texto[m.end():]) for m in _NOMBRE.finditer(texto)]
    return list(dict.fromkeys(v for v in vistas if v))


_LA_CLAVE = r"pass(?:word|wd|phrase)?|pwd|contrase[nñ]a|clave|secret"
_DE_CONFIGURACION = [re.compile(p) for p in (
    rf"""(?i)(?:{_LA_CLAVE})\w{{0,30}}["']?[ \t]{{0,20}}(?:=>|[:=,])[ \t]{{0,20}}["']?([^\s"'<>;,)]{{4,200}})""",  # DB_PASSWORD=x, "password": "x", define('DB_PASSWORD', 'x')
    rf"""(?i)\b(?:key|name)=["'][^"']{{0,60}}(?:{_LA_CLAVE})[^"']{{0,60}}["']\s{{1,20}}value=["']([^"']{{4,200}})["']""",
    rf"""(?i)<(?:\w{{1,20}}:)?\w{{0,30}}(?:{_LA_CLAVE})\w{{0,30}}>\s{{0,40}}(?:<value>\s{{0,40}})?([^<\s][^<]{{2,200}}?)\s{{0,40}}</""",
    r"""(?i)\bnet\s{1,5}use\s[^\n]{0,200}?/user:\S{1,80}[ \t]{1,5}([^\s/]\S{3,64})""", r"""(?i)\bnet\s{1,5}use\s{1,5}\S{1,20}\s{1,5}\\\\\S{1,200}[ \t]{1,5}([^\s/*]\S{3,64})[ \t]{1,5}/user:""")]
_NO_ES_CLAVE = re.compile(r"(?i)[$%{(=*\[&]|(?:null|none|nil|true|false|undefined|empty|required|string|text|getenv|env\(|os\.|process\.|config|input|request|this\.|self\.|x+$|\*+$|tu[_-]|your|change.?me$|example)|https?://")


def en_un_fichero(texto: str) -> list[str]:
    """Las que lleva escritas una configuración o un guion, en las formas de siempre."""
    vistas = [m[1] for patron in _DE_CONFIGURACION for m in patron.finditer(texto) if not _NO_ES_CLAVE.match(m[1])]
    return list(dict.fromkeys([*vistas, *(m[1] for patron in (_EN_ORDEN, _EN_URL) for m in patron.finditer(texto) if not m[1].isdigit() and not m[1].startswith(("/", "-", "$")))]))


def tapar(texto: str, buscar: Callable[[str], list[str]] = contrasenas) -> tuple[str, list[str]]:
    """El texto con las contraseñas tapadas, y las que llevaba."""
    encontradas = buscar(texto)
    for valor in sorted(encontradas, key=len, reverse=True):
        texto = texto.replace(valor, enmascarar(valor))
    return texto, encontradas


def es_de_clave(atributo: str, valor: str) -> bool:
    """Un atributo cuyo nombre dice que guarda una contraseña y cuyo valor no es una fecha ni un número."""
    return bool(re.search(r"(?i)pwd|passw|contrase|clave|secret", atributo)) and len(valor) >= 4 and not re.fullmatch(r"-?[\d.]+Z?|(?i:true|false)", valor)
