"""Convierte lo que se escribe en la ventana en un alcance y unas opciones, y lo explica con palabras."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path

from ..alcance import Alcance, ErrorAlcance, Regla, es_interno, es_ip, normalizar_host
from ..escaneo import RITMO, ErrorUso, SinPermiso, comprobar, leer_ritmo
from ..modelo import limpiar
from ..motor import Opciones
from ..sesion import Cuenta

MODOS = ("pasivo", "normal", "profundo")
# Por qué se puede mirar: lo que queda escrito en el alcance. Con «{}» hace falta decir algo más.
PERMISOS = {"laboratorio": "laboratorio de práctica", "mio": "es mío", "recompensas": "{}", "encargo": "encargo de {}"}
FALTA_DETALLE = {"recompensas": "Pega la dirección del programa de recompensas.", "encargo": "Escribe quién te lo ha encargado."}
RITMOS = {"laboratorio": 150.0}  # la máquina es solo para ti
HILOS_EN_LABORATORIO = 80  # está al otro lado de una VPN: casi todos estarán esperando respuesta
SE_PUEDE_TOCAR = ("laboratorio", "mio")  # donde romper algo no le hace daño a nadie más
RUTAS = Path("/proc/net/route")
LARGO = 4000
LARGOS = {"objetivo": 60_000, "evitar": 60_000, "pegado": 16_000}  # hay programas con cientos de sitios, y cookies muy largas
CUENTAS = 4


class ErrorPedido(ErrorUso):
    """Algo de lo escrito no vale. `campo` dice dónde está."""

    def __init__(self, campo: str, motivo: str):
        super().__init__(motivo)
        self.campo = campo


@dataclass
class Pedido:
    alcance: Alcance
    opciones: Opciones
    programa: str
    cuentas: list[Cuenta] = field(default_factory=list)  # con qué entrar; no se guardan en ningún sitio


def leer(datos: dict) -> Pedido:
    """El escaneo que se pide, listo para empezar."""
    modo, permiso, detalle = (_texto(datos, campo) for campo in ("modo", "permiso", "detalle"))
    if modo not in MODOS:
        raise ErrorPedido("modo", "Elige hasta dónde llegar.")
    objetivos = _objetivos(datos)
    if permiso and permiso not in PERMISOS or not permiso and modo != "pasivo":
        raise ErrorPedido("permiso", "Di de dónde sale tu permiso. Sin él solo se pueden mirar fuentes públicas.")
    if permiso in FALTA_DETALLE and not detalle:
        raise ErrorPedido("detalle", FALTA_DETALLE[permiso])

    programa = _sin_comentarios(_texto(datos, "nombre")) or _nombre(objetivos[0])
    alcance = _alcance([("nombre", f"@programa: {programa}"), *([("permiso", f"@autorizacion: {_sin_comentarios(PERMISOS[permiso].format(detalle))}")] if permiso else []),
                        *([("cabecera", f"@cabecera: {cabecera}")] if (cabecera := _texto(datos, "cabecera")) else []), *_reglas(datos, objetivos)])
    if modo == "pasivo" and all(map(es_interno, [*alcance.raices(), *alcance.hosts_fijos()])):
        raise ErrorPedido("modo", "Las fuentes públicas solo saben de dominios de internet. Para mirar una IP o un equipo de tu red usa el modo normal.")
    opciones = _opciones(datos, modo, permiso)
    cuentas = _cuentas(datos, alcance) if modo != "pasivo" else []
    opciones.cuentas = len(cuentas)
    try:
        comprobar(alcance, opciones)
    except SinPermiso as e:
        raise ErrorPedido("permiso", str(e)) from None
    return Pedido(alcance, opciones, programa, cuentas)


def explicar(datos: dict) -> dict[str, list[str]]:
    """Qué se mirará con lo que hay escrito hasta ahora. No envía nada a ningún sitio."""
    if not _texto(datos, "objetivo"):
        return {"miras": [], "evitas": [], "dominios": [], "avisos": []}
    objetivos = _objetivos(datos)
    alcance = _alcance(_reglas(datos, objetivos))
    enteros = [t for t in objetivos if _es_dominio(t)]
    con_todo = {f"*.{d}" for d in enteros} & {r.texto for r in alcance.incluye}
    miras = [f"{r.texto} y todos sus subdominios" if f"*.{r.texto}" in con_todo else _con_palabras(r) for r in alcance.incluye if r.texto not in con_todo]
    return {"miras": miras, "evitas": [r.texto for r in alcance.excluye], "dominios": enteros, "avisos": list(_avisos(alcance))}


# ---- piezas ----------------------------------------------------------------

def _texto(datos: dict, campo: str) -> str:
    valor, largo = datos.get(campo, ""), LARGOS.get(campo, LARGO)
    if not isinstance(valor, str) or len(valor) > largo:
        raise ErrorPedido(campo, "Eso no se entiende: escribe un texto más corto.")
    return limpiar(valor, largo)


def _opciones(datos: dict, modo: str, permiso: str) -> Opciones:
    ritmo = _texto(datos, "ritmo")
    semillas = datos.get("semillas", [])
    if not isinstance(semillas, list) or len(semillas) > 500 or not all(isinstance(s, str) and len(s) <= LARGO for s in semillas):
        raise ErrorPedido("semillas", "Esa lista de rutas no se entiende.")
    try:
        opciones = Opciones(modo=modo, ritmo=leer_ritmo(ritmo) if ritmo else RITMOS.get(permiso, RITMO))
    except ValueError as e:
        raise ErrorPedido("ritmo", f"El ritmo {e}.") from None
    if permiso == "laboratorio":
        opciones.hilos, opciones.oast, opciones.puertos = HILOS_EN_LABORATORIO, False, "todos"
    if modo == "pasivo":  # no le envía nada: lo demás no pinta nada aquí
        return opciones
    if datos.get("puertos") is True:
        opciones.puertos = "todos"
    opciones.formularios, opciones.tocar = datos.get("formularios") is True, datos.get("tocar") is True
    if opciones.tocar and permiso not in SE_PUEDE_TOCAR:
        raise ErrorPedido("tocar", "Probar a cambiar cosas solo se puede en un laboratorio o en algo tuyo.")
    opciones.semillas = [limpio for s in semillas if (limpio := limpiar(s.strip(), LARGO)).startswith(("http://", "https://", "/"))]
    return opciones


def _cuentas(datos: dict, alcance: Alcance) -> list[Cuenta]:
    lista = datos.get("cuentas", [])
    if not isinstance(lista, list) or len(lista) > CUENTAS or not all(isinstance(c, dict) for c in lista):
        raise ErrorPedido("cuentas", f"Caben {CUENTAS} cuentas como mucho, cada una con su sitio.")
    return [_cuenta(c, alcance) for c in lista]


def _cuenta(datos: dict, alcance: Alcance) -> Cuenta:
    """Con qué entrar en un sitio. La clave va tal cual se escribió: ni se recorta ni se limpia."""
    sitio, usuario, clave, pegado = (datos.get(campo, "") for campo in ("sitio", "usuario", "clave", "pegado"))
    if not all(isinstance(x, str) and len(x) <= LARGOS["pegado"] for x in (sitio, usuario, clave, pegado)):
        raise ErrorPedido("cuentas", "Eso no se entiende: escribe un texto más corto.")
    sitio, usuario, pegado = sitio.strip(), usuario.strip(), pegado.strip()
    falta = ("Di por dónde se entra: la dirección de la página donde se pone la clave." if not sitio
             else "La dirección por donde se entra empieza por https:// o por http://." if not re.match(r"https?://[^/\s]+", sitio)
             else f"{limpiar(sitio, 100)} no está entre lo que vas a mirar." if not alcance.permite_url(sitio)
             else "Escribe el usuario y la clave, o pega la cookie: no las dos cosas." if pegado and (usuario or clave)
             else "Falta el usuario, o la cookie de tu navegador." if not pegado and not usuario
             else f"Falta la clave de {limpiar(usuario, 60)}." if not pegado and not clave else "")
    if falta:
        raise ErrorPedido("cuentas", falta)
    return Cuenta(sitio, usuario, clave, pegado)


def _sin_comentarios(texto: str) -> str:
    """En un alcance, « #» empieza un comentario."""
    return re.sub(r"(^|\s)#+", r"\1", texto).strip()


def _trozos(texto: str) -> list[str]:
    return list(dict.fromkeys(t for t in re.split(r"[\s,;]+", texto) if t))


def _objetivos(datos: dict) -> list[str]:
    objetivos = _trozos(_texto(datos, "objetivo"))
    if not objetivos:
        raise ErrorPedido("objetivo", "Escribe un dominio o una IP.")
    if raro := next((t for t in objetivos if t[0] in "@#"), None):
        raise ErrorPedido("objetivo", f"«{raro}» no es un dominio ni una IP.")
    return objetivos


def _reglas(datos: dict, objetivos: list[str]) -> list[tuple[str, str]]:
    """Las líneas del alcance, cada una con el campo del que sale."""
    lineas = []
    for t in objetivos:
        lineas.append(("objetivo", t))
        if datos.get("subdominios") is True and _es_dominio(t):
            lineas.append(("objetivo", f"*.{t}"))
    return lineas + [("evitar", f"!{t.removeprefix('!')}") for t in _trozos(_texto(datos, "evitar"))]


def _alcance(lineas: list[tuple[str, str]]) -> Alcance:
    try:
        return Alcance.de_texto("\n".join(linea for _, linea in lineas) + "\n")
    except ErrorAlcance as e:
        numero, _, motivo = str(e).removeprefix("línea ").partition(": ")
        campo, motivo = (lineas[int(numero) - 1][0], motivo) if numero.isdigit() else ("objetivo", str(e))
        raise ErrorPedido(campo, motivo[:1].upper() + motivo[1:] + ".") from None


def _es_dominio(texto: str) -> bool:
    """Un nombre entero: ni IP, ni comodín, ni un puerto o una ruta suyos."""
    return "." in texto.strip(".") and not es_ip(texto) and not set("/:*!") & set(texto) and normalizar_host(texto) is not None


def _nombre(objetivo: str) -> str:
    try:
        return str(ipaddress.ip_network(objetivo)) if "/" in objetivo else objetivo if es_ip(objetivo) else _host(objetivo)
    except ValueError:
        return _host(objetivo)


def _host(objetivo: str) -> str:
    resto = objetivo.partition("://")[2] or objetivo
    return resto.lstrip("!*.").split("/")[0].partition(":")[0] or objetivo


def _con_palabras(r: Regla) -> str:
    if r.red is not None:
        quien = f"las {r.red.num_addresses} direcciones de {r.red}" if r.red.num_addresses > 1 else str(r.red.network_address)
    else:
        quien = f"los subdominios de {r.base}" if r.base else r.exacto
    limites = " y ".join(x for x in (f"en el puerto {r.puerto}" if r.puerto else "", f"en {r.ruta}" if r.ruta else "") if x)
    return f"{quien}, solo {limites}" if limites else quien


def _avisos(alcance: Alcance):
    enteros = {r.exacto for r in alcance.incluye if r.exacto and not r.puerto and not r.ruta}
    for r in alcance.incluye:
        if r.exacto and (r.puerto or r.ruta) and r.exacto not in enteros:
            yield f"Has escrito la dirección de una página: no se mirará nada más de ese equipo. Para mirarlo entero, escribe {r.exacto}."
        elif r.exacto and r.exacto.startswith("www.") and r.exacto[4:] not in enteros:
            yield f"Para mirar el dominio entero y no solo su web, escribe {r.exacto[4:]}."
    if cortos := [r.exacto for r in alcance.incluye if r.exacto and "." not in r.exacto and r.exacto != "localhost"]:
        yield f"Sin ningún punto solo se encuentran equipos de tu red: {', '.join(cortos[:5])}. Si es un dominio, escríbelo entero, como {cortos[0]}.com."
    if lejos := next((r for r in alcance.incluye if r.red is not None and _sin_camino(r.red.network_address)), None):
        yield f"Este equipo no tiene un camino propio hacia {lejos.red.network_address}. Si es de un laboratorio, conecta antes su VPN."
    if inutiles := alcance.sin_efecto():
        yield f"Esto no quita nada de lo que vas a mirar, quizá por una errata: {', '.join(inutiles[:5])}."


def _sin_camino(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """¿Es de una red privada a la que solo se iría por la salida a internet? Suele ser la VPN sin conectar."""
    if ip.version != 4 or not ip.is_private or ip.is_loopback:
        return False
    try:
        rutas = [(int.from_bytes(bytes.fromhex(c[1]), "little"), int.from_bytes(bytes.fromhex(c[7]), "little")) for linea in RUTAS.read_text().splitlines()[1:] if (c := linea.split())]
    except (OSError, ValueError, IndexError):
        return False
    return bool(rutas) and not any(mascara and int(ip) & mascara == destino for destino, mascara in rutas)
