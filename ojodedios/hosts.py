"""Apunta en /etc/hosts los nombres de un escaneo con permiso, sin ver contraseñas."""

from __future__ import annotations

import ipaddress
import re
import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .alcance import Alcance, es_interno, es_ip, normalizar_host, situar
from .escaneo import apodo
from .modelo import Estado

HOSTS = Path("/etc/hosts")
_NUESTRA = re.compile(r"^[0-9a-f.:]+( [a-z0-9._-]+)+ # eyeofgod [a-z0-9-]+$")


@dataclass(frozen=True)
class Propuesta:
    """Cambios propuestos sobre /etc/hosts a partir de un escaneo."""

    lineas: list[str]
    estan: list[str]
    viejas: list[str]
    chocan: list[tuple[str, str]]
    rechazados: list[str]


def nuestras(texto: str, programa: str | None = None) -> list[str]:
    """Devuelve las líneas puestas por Eye of God, todas o las de un programa."""
    sufijo = f" # eyeofgod {apodo(programa)}" if programa is not None else None
    return [
        linea
        for linea in texto.splitlines()
        if _NUESTRA.fullmatch(linea) and (sufijo is None or linea.endswith(sufijo))
    ]


def propuesta(estado: Estado, alcance: Alcance, texto: str) -> Propuesta:
    """Calcula qué líneas añadir o quitar en /etc/hosts para este escaneo."""
    aceptados, rechazados = _clasificar_candidatos(estado, alcance)
    registros = _analizar_fichero(texto)
    ip_de = dict(aceptados)
    viejas = list(dict.fromkeys(r.linea for r in registros if r.propia and any(ip_de.get(n, r.ip) != r.ip for n in r.nombres)))

    estan: list[str] = []
    chocan: list[tuple[str, str]] = []
    por_ip: dict[str, list[str]] = {}
    for nombre, ip in aceptados:
        # Si varias líneas lo nombran, el sistema hace caso a la primera.
        manda = next((r.ip for r in registros if nombre in r.nombres and r.linea not in viejas), "")
        if manda == ip:
            estan.append(nombre)
        elif manda:
            chocan.append((nombre, manda))
        else:
            por_ip.setdefault(ip, []).append(nombre)
    lineas = [f"{ip} {' '.join(sorted(por_ip[ip]))} # eyeofgod {apodo(estado.programa)}" for ip in sorted(por_ip, key=_clave_ip)]
    return Propuesta(lineas, estan, viejas, chocan, rechazados)


def leer() -> str:
    return HOSTS.read_text(encoding="utf-8", errors="replace") if HOSTS.exists() else ""


def poner(plan: Propuesta, con: tuple[str, ...] = ("sudo",)) -> str:
    """Quita lo viejo, añade lo nuevo y mira cómo ha quedado. Devuelve qué ha fallado, o nada."""
    if plan.viejas and (error := aplicar(orden_quitar(plan.viejas, con))):
        return f"No se pudo quitar lo anterior: {error}"
    if plan.lineas and (error := aplicar(*orden_anadir(plan.lineas, leer(), con))):
        return f"No se pudo añadir: {error}"
    quedan = set(leer().splitlines())
    return "" if quedan.issuperset(plan.lineas) and quedan.isdisjoint(plan.viejas) else f"No quedó todo aplicado en {HOSTS}."


def quitar(lineas: list[str], con: tuple[str, ...] = ("sudo",)) -> str:
    if lineas and (error := aplicar(orden_quitar(lineas, con))):
        return f"No se pudo quitar: {error}"
    return "" if set(leer().splitlines()).isdisjoint(lineas) else f"Aún quedan líneas sin quitar en {HOSTS}."


def a_mano(plan: Propuesta, texto: str) -> list[str]:
    """Las mismas órdenes, para escribirlas en una terminal."""
    ordenes = [shlex.join(orden_quitar(plan.viejas))] if plan.viejas else []
    if plan.lineas:
        entrada = orden_anadir(plan.lineas, texto)[1].removesuffix("\n")
        ordenes.append(f"echo {shlex.quote(entrada)} | sudo tee -a {shlex.quote(str(HOSTS))}")
    return ordenes


def orden_anadir(lineas: list[str], texto: str, con: tuple[str, ...] = ("sudo",)) -> tuple[list[str], str]:
    """Orden para añadir líneas al final de HOSTS y texto para su entrada estándar."""
    argumentos = [*con, "tee", "-a", str(HOSTS)]
    if not lineas:
        return argumentos, ""
    prefijo = "\n" if texto and not texto.endswith("\n") else ""
    return argumentos, prefijo + "\n".join(lineas) + "\n"


def orden_quitar(lineas: list[str], con: tuple[str, ...] = ("sudo",)) -> list[str]:
    """Orden para borrar exactamente líneas nuestras de HOSTS."""
    argumentos = [*con, "sed", "-i", "--follow-symlinks"]
    for linea in lineas:
        if not _NUESTRA.fullmatch(linea):
            raise ValueError(f"no es una línea de Eye of God: {linea}")
        argumentos.extend(["-e", f"/^{linea.replace('.', r'\.')}$/d"])
    argumentos.append(str(HOSTS))
    return argumentos


def aplicar(argumentos: list[str], entrada: str = "") -> str:
    """Ejecuta la orden dejando stderr libre para que el sistema pida la contraseña."""
    try:
        resultado = subprocess.run(
            argumentos,
            input=entrada,
            text=True,
            stdout=subprocess.DEVNULL,
            check=False,
        )
    except FileNotFoundError:
        return f"no está el programa {argumentos[0]}"
    except OSError as e:
        return f"no se pudo ejecutar {argumentos[0]}: {e.strerror or e}"
    if resultado.returncode == 0:
        return ""
    if resultado.returncode in (126, 127):
        return "la persona no lo autorizó"
    return f"falló con código {resultado.returncode}"


def _clasificar_candidatos(estado: Estado, alcance: Alcance) -> tuple[list[tuple[str, str]], list[str]]:
    candidatos: list[str] = []
    vistos: set[str] = set()
    for web in estado.webs.values():
        nombre = web.get("host", "")
        if nombre and nombre not in vistos:
            vistos.add(nombre)
            candidatos.append(nombre)
    for nombre in estado.virtuales:
        if nombre and not nombre.startswith("*.") and nombre not in vistos:
            vistos.add(nombre)
            candidatos.append(nombre)

    aceptados: list[tuple[str, str]] = []
    rechazados: list[str] = []
    for nombre in candidatos:
        ip = situar(estado.virtuales, nombre)
        if not ip:  # lo conoce el DNS
            continue
        if _es_seguro(nombre, ip, alcance):
            aceptados.append((nombre, normalizar_host(ip)))
        else:
            rechazados.append(nombre)
    return aceptados, rechazados


def _es_seguro(nombre: str, ip: str, alcance: Alcance) -> bool:
    if normalizar_host(nombre) != nombre or "." not in nombre or es_ip(nombre):
        return False
    if nombre == "localhost" or nombre.endswith(".localhost"):
        return False
    if not es_ip(ip) or not alcance.permite(ip) or alcance.veta(nombre):
        return False
    return es_interno(nombre) or any(regla.red is None and regla.casa(nombre) for regla in alcance.incluye)


@dataclass(frozen=True)
class _Registro:
    linea: str
    ip: str
    nombres: frozenset[str]
    propia: bool


def _analizar_fichero(texto: str) -> list[_Registro]:
    registros = []
    for linea in texto.splitlines():
        ip, *nombres = linea.split("#", 1)[0].split() or [""]
        if es_ip(ip) and nombres:
            registros.append(_Registro(linea, normalizar_host(ip), frozenset(normalizar_host(n) or n.lower() for n in nombres), bool(_NUESTRA.fullmatch(linea))))
    return registros


def _clave_ip(ip: str) -> tuple[int, int]:
    direccion = ipaddress.ip_address(ip)
    return direccion.version, int(direccion)
