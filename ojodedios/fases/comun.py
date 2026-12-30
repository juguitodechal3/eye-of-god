"""Operaciones que comparten varias fases."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime
from urllib.parse import urlsplit

from ..alcance import es_ip, normalizar_host
from ..analisis.js import Secreto
from ..analisis.personales import Personales
from ..modelo import Hallazgo, enmascarar, orden_curl
from ..motor import Contexto


TU_HOSTS = "tu /etc/hosts"


def direccion_base(esquema: str, host: str, puerto: int) -> str:
    autoridad = f"[{host}]" if ":" in host else host
    return f"{esquema}://{autoridad}" + ("" if puerto == {"http": 80, "https": 443}[esquema] else f":{puerto}")


def base_de(url: str) -> str:
    partes = urlsplit(url)
    return direccion_base(partes.scheme, partes.hostname or "", partes.port or (443 if partes.scheme == "https" else 80))


def ruta_autorizada(ctx: Contexto, base: str) -> str:
    """Vacía, o «/app» si del sitio solo se autoriza eso: entonces se busca a partir de ahí."""
    partes = urlsplit(base)
    return ctx.alcance.ruta_inicial(partes.hostname or "", puerto_de(base)).rstrip("/")


def puerto_de(base: str) -> int:
    partes = urlsplit(base)
    return partes.port or (443 if partes.scheme == "https" else 80)


def anotar_nombre(ctx: Contexto, nombre: str, fuente: str) -> bool:
    """Añade un nombre al inventario si está en el alcance. Devuelve True si es nuevo."""
    nombre = normalizar_host(nombre)
    if nombre is None or es_ip(nombre) or not ctx.alcance.permite(nombre):
        return False
    nuevo = nombre not in ctx.estado.subdominios
    ficha = ctx.estado.subdominios.setdefault(nombre, {"fuentes": [], "ips": [], "cname": [], "comodin": False})
    if fuente not in ficha["fuentes"]:
        ficha["fuentes"] = sorted([*ficha["fuentes"], fuente])
    return nuevo


def sembrar(ctx: Contexto) -> None:
    """Los hosts escritos en el alcance y los que este equipo ya conoce forman parte del inventario aunque nadie los descubra."""
    for host in ctx.alcance.hosts_fijos():
        anotar_nombre(ctx, host, "alcance")
    for nombre, ips in ctx.resolutor.hosts.items():
        if any(map(ctx.alcance.permite_ip, ips)):
            anotar_nombre(ctx, nombre, TU_HOSTS)


def webs_principales(ctx: Contexto) -> list[str]:
    """Sitios que merecen un análisis a fondo: ni clones ni simples redirecciones."""
    return [base for base, w in ctx.estado.webs.items() if not w.get("clon_de") and not w.get("redirige")]


def datos_a_la_vista(base: str, url: str, p: Personales) -> Hallazgo:
    solo_correos = set(p.cuantos) == {"correos"}
    return Hallazgo(
        "datos-expuestos", "Datos de personas a la vista de cualquiera", "critica" if p.con_claves else "media" if solo_correos else "alta", "confirmada" if p.con_claves else "probable", base, url=url,
        descripcion="La dirección contesta con datos de personas sin preguntar quién los pide." + (" Puede ser un directorio público a propósito." if solo_correos else ""),
        evidencia=f"la respuesta trae {p}. Aquí no se guarda ninguno", reproducir=orden_curl(url), remedio="Exige haber entrado, y devuelve solo los campos que hacen falta. Las contraseñas, ni en resumen.",
        referencias=["https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"])


def anotar_secreto(ctx: Contexto, base: str, url: str, secreto: Secreto) -> None:
    """El valor completo va a un fichero privado; en el informe solo aparece enmascarado."""
    huella = hashlib.sha256(secreto.valor.encode()).hexdigest()[:10]
    h = Hallazgo(
        "secreto-expuesto", f"Secreto en contenido público: {secreto.tipo}", secreto.severidad,
        "revisar" if secreto.tipo in ("posible secreto", "JWT", "clave de API de Google") else "probable", base, url=url, parametro=huella,
        descripcion="No se ha probado si la credencial funciona. Compruébalo solo si el programa lo permite.",
        evidencia=f"{enmascarar(secreto.valor)}; completo en secretos.jsonl", reproducir=orden_curl(url),
        remedio="Revoca la credencial y sácala del código que llega al navegador.")
    if h.id not in ctx.estado.hallazgos:
        guardar_secreto(ctx, secreto.tipo, url, secreto.valor)
    ctx.hallazgo(h)


def guardar_secreto(ctx: Contexto, tipo: str, donde: str, valor: str, de_quien: str = "") -> None:
    """Entero, solo en un fichero que no lee nadie más que el usuario."""
    linea = {"fecha": datetime.now().isoformat(timespec="seconds"), "tipo": tipo, "url": donde, "valor": valor} | ({"de": de_quien} if de_quien else {})
    descriptor = os.open(ctx.carpeta / "secretos.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(descriptor, "a", encoding="utf-8", errors="replace") as f:
        f.write(json.dumps(linea, ensure_ascii=False) + "\n")
