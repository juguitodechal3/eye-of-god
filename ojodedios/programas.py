"""Trae el alcance de un programa de recompensas desde fuentes públicas y lo escribe como un fichero de alcance."""

from __future__ import annotations

import csv
import difflib
import http.client
import io
import ipaddress
import json
import re
import urllib.error
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass, field
from urllib.parse import unquote

from .alcance import Alcance, ErrorAlcance
from .escaneo import ErrorUso
from .modelo import cuenta, limpiar
from .red import AGENTE

HACKERONE = "https://hackerone.com"
LISTAS = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data"  # las publica y las renueva cada hora un proyecto ajeno
TOPE = 5_000_000
ESPERA = 30
PEDIDO = "Escribe la dirección del programa en HackerOne, Bugcrowd, Intigriti o YesWeHack, o «hackerone/nombre»."

_DIRECCIONES = (("hackerone", r"(?:https://(?:www\.)?hackerone\.com|hackerone)/([\w-]+)"), ("bugcrowd", r"(?:https://(?:www\.)?bugcrowd\.com(?:/engagements)?|bugcrowd)/([\w-]+)"),
                ("intigriti", r"(?:https://(?:www\.|app\.)?intigriti\.com(?:/researcher)?/programs|intigriti)/([\w.& -]+(?:/[\w.& -]+)?)"), ("yeswehack", r"(?:https://(?:www\.)?yeswehack\.com/programs|yeswehack)/([\w-]+)"))
_DE_RED = {"URL", "WILDCARD", "CIDR", "IP_ADDRESS", "API", "DOMAIN", "website", "api", "network", "ip_address", "url", "wildcard", "iprange", "web-application", "ip-address"}
_NOMBRE = re.compile(r"(?i)(?:https?://)?(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,20}[a-z][a-z0-9-]{0,61}[a-z0-9](?::\d+)?(?:/[^\s,;|()\"'<>]*)?")
_LIMITES = re.compile(r"(?i)rate.?limit|(?:requests?|reqs?)\s*(?:per|/|a)\s*(?:second|sec|s|minute|min)\b|\brps\b|automated|automatic scan|scanner|scanning|brute.?forc|denial.of.service|\bx-[a-z]+(?:-[a-z]+)*\b|user-agent")
_RITMO = re.compile(r"(?i)(\d{1,7})\s*(?:requests?|reqs?)\s*(?:per|/|a)\s*(second|sec|s|minute|min)\b")

_TRAMO = re.compile(r"(\d+\.\d+\.\d+\.\d+)\s*[-–]\s*(\d+(?:\.\d+\.\d+\.\d+)?)")
# «Lo que no esté en la lista queda fuera»: es lo que ya hace cualquier fichero de alcance.
_LO_DEMAS = re.compile(r"(?i)(?:all|any|anything|everything|other)\b[^.*/]{0,80}\bnot\s+(?:been\s+)?(?:explicit\w*\s+|specifically\s+|expressly\s+)?(?:listed|mentioned|included|part)\b[^.*/]{0,60}\.?")


@dataclass
class Programa:
    nombre: str
    direccion: str
    texto: str = ""  # el fichero de alcance
    avisos: list[str] = field(default_factory=list)
    por_leer: list[str] = field(default_factory=list)  # exclusiones que hay que añadir a mano
    dentro: int = 0
    fuera: int = 0
    abierto: bool = True


@dataclass(frozen=True)
class _Objetivo:
    texto: str
    clase: str
    nota: str
    dentro: bool


def traer(pedido: str) -> Programa:
    plataforma, nombre = _leer_pedido(pedido)
    if plataforma == "hackerone":
        programa, objetivos, abierto = _de_hackerone(nombre)
    else:
        programa, objetivos, abierto = _de_lista(plataforma, nombre)
    if not objetivos:
        raise ErrorUso(f"{programa.nombre} no publica ningún objetivo")
    _escribir(programa, objetivos, abierto)
    return programa


def _leer_pedido(pedido: str) -> tuple[str, str]:
    for plataforma, forma in _DIRECCIONES:
        if m := re.match(forma + r"(?:[/?#]|$)", unquote(pedido.strip())):
            return plataforma, m[1]
    raise ErrorUso(f"no conozco ese programa. {PEDIDO}")


# ---- descargar --------------------------------------------------------------

class _SinDesvios(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


def _bajar(url: str, donde: str) -> str:
    peticion = urllib.request.Request(url, headers={"User-Agent": AGENTE, "Accept": "*/*"})
    try:
        with urllib.request.build_opener(_SinDesvios).open(peticion, timeout=ESPERA) as r:
            cuerpo = r.read(TOPE + 1)
    except urllib.error.HTTPError as e:
        with e:
            if e.code == 404:
                raise ErrorUso(f"no encuentro ese programa en {donde}. Mira que el nombre esté bien y que sea público") from None
            raise ErrorUso(f"{donde} contesta con un error {e.code}. Prueba dentro de un rato") from None
    except (OSError, ValueError, http.client.HTTPException) as e:
        raise ErrorUso(f"no llego a {donde}: {limpiar(str(getattr(e, 'reason', e)), 120)}") from None
    if len(cuerpo) > TOPE:
        raise ErrorUso(f"lo que manda {donde} es demasiado grande para ser una lista de objetivos")
    return cuerpo.decode("utf-8", "replace")


def _de_hackerone(nombre: str) -> tuple[Programa, list[_Objetivo], bool]:
    texto = _bajar(f"{HACKERONE}/teams/{nombre}/assets/download_csv.csv", "HackerOne")
    filas = list(csv.DictReader(io.StringIO(texto)))
    if not texto.startswith("identifier,") or any(f.get("identifier") is None for f in filas):
        raise ErrorUso("no entiendo lo que contesta HackerOne: puede que haya cambiado de formato")
    return (Programa(nombre, f"https://hackerone.com/{nombre}"), [_Objetivo(f["identifier"], f.get("asset_type") or "", f.get("instruction") or "", f.get("eligible_for_submission") != "false") for f in filas], True)


def _de_lista(plataforma: str, nombre: str) -> tuple[Programa, list[_Objetivo], bool]:
    titulo = {"bugcrowd": "Bugcrowd", "intigriti": "Intigriti", "yeswehack": "YesWeHack"}[plataforma]
    try:
        programas = json.loads(_bajar(f"{LISTAS}/{plataforma}_data.json", titulo))
        por_nombre = {_nombre_de(plataforma, p).lower(): p for p in programas}
        nombre = nombre.lower()
        elegidos = [p for clave, p in por_nombre.items() if clave == nombre or plataforma == "intigriti" and nombre in (clave.split("/")[0], f"{clave}/detail")]
        if len(elegidos) != 1:
            parecidos = [c for c in por_nombre if c.startswith(f"{nombre}/")] or difflib.get_close_matches(nombre, por_nombre, 5, 0.5) or [c for c in por_nombre if difflib.SequenceMatcher(None, nombre, c.split("/")[0]).ratio() > 0.6][:5]
            raise ErrorUso(f"no encuentro «{limpiar(nombre, 60)}» entre los programas públicos de {titulo}" + (f". ¿Será {', '.join(limpiar(c, 60) for c in parecidos)}?" if parecidos else ""))
        p = elegidos[0]
        objetivos = [_Objetivo(str(t.get("uri") or t.get("target") or t.get("endpoint") or ""), str(t.get("type") or ""), str(t.get("description") or t.get("instruction") or ""), dentro)
                     for lista, dentro in (("in_scope", True), ("out_of_scope", False)) for t in p["targets"][lista]]
        direccion = str(p.get("url") or f"https://yeswehack.com/programs/{p['id']}")
        return Programa(limpiar(p["name"], 80), limpiar(direccion, 200), avisos=["Pide aceptar sus condiciones en su página antes de empezar."] if p.get("tacRequired") else []), objetivos, p.get("status", "open") == "open" and not p.get("disabled")
    except (ValueError, TypeError, KeyError, AttributeError, IndexError):
        raise ErrorUso(f"no entiendo la lista de {titulo}: puede que haya cambiado de formato") from None


def _nombre_de(plataforma: str, p: dict) -> str:
    if plataforma == "yeswehack":
        return p["id"]
    if plataforma == "intigriti":
        return f"{p['company_handle']}/{p['handle']}" if p.get("handle") else p["url"].split("/programs/")[1].removesuffix("/detail")
    return p["url"].rstrip("/").rsplit("/", 1)[1]


# ---- convertir --------------------------------------------------------------

def reglas_de(texto: str) -> list[str]:
    """Las reglas que dice ese texto, si es un objetivo, varios seguidos o uno con una nota al lado. Con cualquier otra cosa, ninguna."""
    if m := _TRAMO.fullmatch(texto.strip()):
        return _redes(m[1], m[2] if "." in m[2] else f"{m[1].rpartition('.')[0]}.{m[2]}")
    texto = re.sub(r"\((?![^()]*\.[a-z]{2,})[^()]*\)| ?[-–—] [^.,|;]*$", " ", limpiar(texto, 4000))
    reglas = [_regla(trozo) for trozo in re.split(r"[\s,;|]+", texto) if trozo not in ("", "and", "y", "&")]
    return [r for r in reglas if r] if reglas and all(reglas) else []


def _redes(primera: str, ultima: str) -> list[str]:
    try:
        redes = [str(r).removesuffix("/32") for r in ipaddress.summarize_address_range(ipaddress.IPv4Address(primera), ipaddress.IPv4Address(ultima))]
    except ValueError:
        return []
    return redes if all(map(_regla, redes)) else []


def _regla(texto: str) -> str:
    texto = re.sub(r"(?i)^wss?://", "", texto.strip())
    if not re.search(r"[.:]", texto) or re.search(r"[<>{}\[\]!@#]", texto.replace("[", "", 1) if texto.startswith("[") else texto):
        return ""
    sin_esquema = texto if "://" in texto else texto.lower().rstrip(".")
    try:
        Alcance.de_texto(sin_esquema)
    except ErrorAlcance:
        return ""
    return sin_esquema


def _escribir(p: Programa, objetivos: list[_Objetivo], abierto: bool) -> None:
    dentro, fuera, aparte = [], [], []
    for o in objetivos:
        reglas = reglas_de(o.texto) if o.clase in _DE_RED or o.clase.lower() in ("other", "", "collection") else []
        if o.dentro:
            dentro += [(r, o.nota) for r in reglas]
            if not reglas:
                aparte.append(f"{limpiar(o.texto, 160)} ({limpiar(o.clase, 40) or 'sin tipo'})")
        elif reglas:
            fuera += reglas
        elif _LO_DEMAS.fullmatch(limpiar(o.texto, 400)):
            continue
        elif o.clase in _DE_RED or o.clase.lower() in ("other", ""):
            p.por_leer.append(limpiar(o.texto, 400))
            fuera += _nombrados(o.texto)
        else:
            aparte.append(f"fuera: {limpiar(o.texto, 160)} ({limpiar(o.clase, 40)})")
    incluidos = {r for r, _ in dentro}
    fuera = [r for r in dict.fromkeys(fuera) if r not in incluidos]
    notas = [frase for o in objetivos for frase in _frases(o.nota) if _LIMITES.search(frase)]
    p.avisos += [f"El programa dice: «{n}»" for n in dict.fromkeys(notas)][:12]
    ritmos = [int(m[1]) / (60 if m[2].lower().startswith("m") else 1) for n in notas for m in _RITMO.finditer(n) if int(m[1])]
    p.dentro, p.fuera, p.abierto = len(incluidos), len(fuera), abierto
    if not incluidos:
        raise ErrorUso(f"ninguno de los objetivos de {p.nombre} es un dominio, una dirección o una red que se pueda escanear: {'; '.join(aparte[:4]) or 'están tapados'}")
    p.texto = "\n".join(_lineas(p, dentro, fuera, aparte, abierto, min(ritmos, default=0))) + "\n"
    try:
        Alcance.de_texto(p.texto)
    except ErrorAlcance as e:
        raise ErrorUso(f"no he sabido convertir ese alcance ({e}). Es un fallo del programa: escríbelo a mano") from None


def _lineas(p: Programa, dentro: list[tuple[str, str]], fuera: list[str], aparte: list[str], abierto: bool, ritmo: float) -> Iterator[str]:
    permiso = f"@autorizacion: {_en_una_linea(p.direccion)}"
    yield "# Traído de una lista pública: puede estar anticuada. Compáralo con la página del programa y lee allí sus normas."
    yield f"@programa: {_en_una_linea(p.nombre)}"
    if p.por_leer or not abierto:
        yield ""
        if not abierto:
            yield "# Este programa aparece cerrado: sin permiso no se puede escanear."
        if p.por_leer:
            yield "# Lee esto antes: exclusiones que tienes que añadir a mano, una por línea y con «!» delante."
            yield from (f"#   - {t}" for t in p.por_leer)
        yield "# Cuando esté bien, quita la almohadilla de la línea siguiente. Hasta entonces no se escanea."
        yield f"# {permiso}"
    else:
        yield permiso
    if ritmo:
        yield f"@ritmo: {ritmo:g}     # es lo que piden"
    if p.avisos:
        yield ""
        yield from (f"# Aviso: {_en_una_linea(a)}" for a in p.avisos)
    yield ""
    notas: dict[str, str] = {}
    for regla, nota in dentro:
        notas.setdefault(regla, limpiar(nota, 160))
    yield from (regla + (f"     # {nota}" if nota else "") for regla, nota in notas.items())
    if fuera:
        yield ""
        yield from (f"!{r}" for r in fuera)
    if aparte:
        yield ""
        yield f"# {cuenta(len(aparte), 'objetivo', 'objetivos')} que este programa no sabe mirar:"
        yield from (f"#   - {t}" for t in aparte)


def _en_una_linea(texto: str) -> str:
    return limpiar(texto, 400).replace("#", "")


def _nombrados(texto: str) -> list[str]:
    """Los nombres que aparecen dentro de una frase. Para excluir de más, que nunca es malo."""
    return [r for m in _NOMBRE.finditer(limpiar(texto, 4000)) if (r := _regla(m[0].rstrip(".")))]


def _frases(texto: str) -> list[str]:
    return [limpiar(f, 240) for f in re.split(r"(?<=[.!?])\s+|[\r\n]+", texto[:20_000]) if f.strip()]
