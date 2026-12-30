"""Rutas, secretos y referencias escondidas en JavaScript y en HTML."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import urljoin

_ENDPOINT = re.compile(r"""["'`](
    https?://[^\s"'`<>\\{}|]{4,300}
  | /[A-Za-z0-9_~.%@:${}-][A-Za-z0-9_~.%@:${}/-]{0,200}(?:\?[^\s"'`<>\\]{0,200})?
  | (?:api|rest|graphql|v\d)/[A-Za-z0-9_~.%:${}/-]{2,200}(?:\?[^\s"'`<>\\]{0,200})?
  | [A-Za-z0-9_/-]{1,100}\.(?:php|aspx?|jspx?|do|action|json|cgi)(?:\?[^\s"'`<>\\]{0,200})?
)["'`]""", re.X)
_NOMBRE_OFUSCADO = re.compile(r"_0x[0-9a-f]{4,8}\b")


def ofuscado(codigo: str) -> bool:
    """Los ofuscadores más usados dejan cientos de nombres como «_0x3f2a1c» y guardan cifrados los textos."""
    return len(set(_NOMBRE_OFUSCADO.findall(codigo))) >= 30


def endpoints(codigo: str) -> list[str]:
    rutas = dict.fromkeys(m.group(1) for m in _ENDPOINT.finditer(codigo))
    if ofuscado(codigo):  # entre tanto texto cifrado, alguno parece una ruta; las de verdad casi nunca mezclan mayúsculas
        return [r for r in rutas if r.startswith("http") or r == r.lower()]
    return list(rutas)


# ---- secretos --------------------------------------------------------------

@dataclass(frozen=True)
class Secreto:
    tipo: str
    valor: str
    severidad: str


_PATRONES = [(tipo, severidad, re.compile(patron)) for tipo, severidad, patron in (
    ("clave de acceso de AWS", "media", r"\b((?:AKIA|ASIA)[A-Z2-7]{16})\b"),
    ("clave secreta de AWS", "critica", r"(?i)aws.{0,20}secret.{0,20}[\"']([A-Za-z0-9/+=]{40})[\"']"),
    ("clave de API de Google", "baja", r"\b(AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])"),
    ("secreto OAuth de Google", "alta", r"\b(GOCSPX-[0-9A-Za-z_-]{28})(?![0-9A-Za-z_-])"),
    ("token de GitHub", "critica", r"\b(gh[pousr]_[0-9A-Za-z]{36,255}|github_pat_[0-9A-Za-z_]{82})\b"),
    ("token de GitLab", "critica", r"\b(glpat-[0-9A-Za-z_-]{20,})(?![0-9A-Za-z_-])"),
    ("token de Slack", "alta", r"\b(xox[abeoprs]-[0-9A-Za-z-]{10,})(?![0-9A-Za-z-])"),
    ("webhook de Slack", "media", r"(https://hooks\.slack\.com/services/T[0-9A-Z]{6,}/B[0-9A-Z]{6,}/[0-9A-Za-z]{20,})"),
    ("clave secreta de Stripe", "critica", r"\b((?:sk|rk)_live_[0-9A-Za-z]{20,})\b"),
    ("clave de SendGrid", "alta", r"\b(SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43})(?![0-9A-Za-z_-])"),
    ("clave de Mailgun", "alta", r"\b(key-[0-9a-f]{32})\b"),
    ("token de npm", "alta", r"\b(npm_[0-9A-Za-z]{36})\b"),
    ("clave de un proveedor de IA", "alta", r"\b(sk-(?:ant|proj)-[0-9A-Za-z_-]{30,})(?![0-9A-Za-z_-])"),
    ("token de bot de Telegram", "alta", r"\b(\d{8,10}:AA[0-9A-Za-z_-]{33})(?![0-9A-Za-z_-])"),
    ("clave privada", "critica", r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----(?:\\r|\\n|\s)*[A-Za-z0-9+/=\\\s]{100,})"),
    ("cadena de conexión con contraseña", "critica",
     r"\b((?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|amqps?|mssql)://[^\s:@/\"'`<>]*:[^\s@/\"'`<>]{3,}@[^\s\"'`<>]+)"),
    ("URL con usuario y contraseña", "media", r"\b(https?://[^\s:@/\"'`<>?#]{2,}:[^\s@/\"'`<>?#]{3,}@[\w.-]+)"),
    ("JWT", "baja", r"(?a)(?<![\w-])(?>[\w-]*?(?=eyJ))(eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,})"),
)]
_GENERICO = re.compile(
    r"(?i)(?:api[_-]?key|api[_-]?secret|client[_-]?secret|access[_-]?token|auth[_-]?token|secret[_-]?key|private[_-]?key|passw(?:or)?d)"
    r"[\"']?\s*[:=]\s*[\"'`]([A-Za-z0-9_/+=.-]{16,128})[\"'`]")
_DE_MENTIRA = re.compile(r"(?i)example|your[_-]|placeholder|changeme|dummy|sample|xxxx|0{8}|1234567890|\.\.\.|undefined")
_CLAVE_DE_TEXTO = re.compile(r"^[A-Za-z]+(?:[._-][A-Za-z]+)+$")
ENTROPIA_MINIMA = 3.5


def entropia(texto: str) -> float:
    return -sum(n / len(texto) * math.log2(n / len(texto)) for n in Counter(texto).values()) if texto else 0.0


def secretos(texto: str) -> list[Secreto]:
    encontrados: dict[str, Secreto] = {}
    for tipo, severidad, patron in _PATRONES:
        for m in patron.finditer(texto):
            valor = m.group(1)
            if not _DE_MENTIRA.search(valor):
                encontrados.setdefault(valor, Secreto(tipo, valor, severidad))
    for m in _GENERICO.finditer(texto):
        valor = m.group(1)
        if (entropia(valor) >= ENTROPIA_MINIMA and any(c.isdigit() for c in valor) and not _DE_MENTIRA.search(valor)
                and not _CLAVE_DE_TEXTO.match(valor) and not any(valor in otro for otro in encontrados)):
            encontrados[valor] = Secreto("posible secreto", valor, "media")
    return list(encontrados.values())


# ---- referencias -----------------------------------------------------------

def mapa_de_fuentes(codigo: str, url: str) -> str:
    m = re.search(r"//[#@]\s*sourceMappingURL=(\S+)\s*$", codigo[-2000:])
    if not m or m.group(1).startswith("data:"):
        return ""
    try:
        return urljoin(url, m.group(1))
    except ValueError:
        return ""


def nombres_en_texto(texto: str, raices: list[str]) -> set[str]:
    """Subdominios de las raíces mencionados en cualquier parte del texto."""
    texto = re.sub(r"(?i)\\u002f|%2f", "/", texto.replace("u002F", "/").replace("u002f", "/"))
    nombres = set()
    for raiz in raices:
        patron = rf"(?i)(?<![a-z0-9_.-])((?:[a-z0-9_](?:[a-z0-9_-]{{0,61}}[a-z0-9_])?\.)+{re.escape(raiz)})(?![a-z0-9-]|\.[a-z0-9])"
        nombres |= {m.lower() for m in re.findall(patron, texto)}
    return nombres


_CUBOS = [(proveedor, dominio, re.compile(patron, re.I)) for proveedor, dominio, patron in (
    ("s3", "amazonaws.com", r"\b([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com"),
    ("s3", "amazonaws.com", r"//s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])"),
    ("gcs", "storage.googleapis.com", r"\bstorage\.googleapis\.com/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])"),
    ("gcs", "storage.googleapis.com", r"\b([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])\.storage\.googleapis\.com"),
    ("azure", "blob.core.windows.net", r"\b([a-z0-9]{3,24})\.blob\.core\.windows\.net"),
)]


def cubos(texto: str) -> set[str]:
    minusculas = texto.lower()  # casi ningún texto los menciona: buscarlo antes ahorra lo caro
    return {f"{proveedor}:{m.lower()}" for proveedor, dominio, patron in _CUBOS if dominio in minusculas for m in patron.findall(texto)}
