"""Qué nombres existen, adónde apuntan y qué quedó colgando."""

from __future__ import annotations

import ipaddress
import re
from importlib import resources
from pathlib import Path

from ..alcance import dominio_registrable, es_ip
from ..dns import ErrorDNS, RespuestaDNS
from ..firmas.nube import proveedor
from ..firmas.toma import REFERENCIA, servicio_de
from ..modelo import Hallazgo, cuenta
from ..motor import Contexto
from .comun import anotar_nombre, sembrar

HILOS_DNS = 40
SECLISTS = Path("/usr/share/seclists/Discovery/DNS")
AFIJOS = ("dev", "stg", "staging", "test", "qa", "uat", "pre", "prod", "api", "admin", "int", "internal", "beta", "old", "new", "v2", "backup", "demo", "app", "web")


def ejecutar(ctx: Contexto) -> str:
    sembrar(ctx)
    raices = ctx.alcance.raices()
    _resolver_conocidos(ctx, list(ctx.estado.subdominios))
    _nombres_inversos(ctx)

    candidatos = [f"{palabra}.{raiz}" for raiz in raices for palabra in palabras(ctx)]
    por_diccionario = _probar_candidatos(ctx, candidatos, "diccionario")
    por_permutacion = _probar_candidatos(ctx, _permutaciones(ctx, raices), "permutación")
    for zona in sorted({dominio_registrable(r) for r in raices}):
        _revisar_zona(ctx, zona)
    completar_ips(ctx)

    vivos = sum(bool(d["ips"]) for d in ctx.estado.subdominios.values())
    descubiertos = cuenta(por_diccionario + por_permutacion, "descubierto", "descubiertos")
    return f"{vivos} de {cuenta(len(ctx.estado.subdominios), 'nombre resuelve', 'nombres resuelven')}, {descubiertos} aquí, {cuenta(len(ctx.estado.ips), 'IP', 'IPs')}"


# ---- resolución ------------------------------------------------------------

def _consultar(ctx: Contexto, nombre: str) -> RespuestaDNS | None:
    """Respuesta A (o AAAA) completa, con su cadena de CNAME. None si nadie contestó."""
    if ctx.resolutor.sabidas(nombre):
        return RespuestaDNS()
    try:
        respuesta = ctx.resolutor.consultar(nombre)
        if not respuesta.valores("A") and not respuesta.inexistente:
            v6 = ctx.resolutor.consultar(nombre, "AAAA")
            respuesta = v6 if v6.valores("AAAA") else respuesta
        return respuesta
    except ErrorDNS:
        return None


def _es_comodin(ctx: Contexto, nombre: str, respuesta: RespuestaDNS) -> bool:
    """¿La zona contesta lo mismo a un nombre inventado?"""
    try:
        inventado = ctx.resolutor.comodin(nombre.split(".", 1)[1])
    except ErrorDNS:
        return False
    ips = respuesta.valores("A")
    if not inventado or {*ips, *respuesta.valores("CNAME")} & inventado:
        return bool(inventado)
    redes = {v.rsplit(".", 2)[0] for v in inventado if es_ip(v)}  # balanceadores que rotan IPs
    return bool(ips) and all(ip.rsplit(".", 2)[0] in redes for ip in ips)


def _anotar_respuesta(ctx: Contexto, nombre: str, respuesta: RespuestaDNS) -> None:
    ficha = ctx.estado.subdominios[nombre]
    ficha["ips"] = ctx.resolutor.sabidas(nombre) or respuesta.valores("A") or respuesta.valores("AAAA")
    ficha["cname"] = respuesta.valores("CNAME")
    if ficha["ips"] and not any(ctx.alcance.permite_ip(ip) for ip in ficha["ips"]):
        direccion = ipaddress.ip_address(ficha["ips"][0])
        if not direccion.is_global:
            ctx.hallazgo(Hallazgo(
                "dns-interno", "El DNS público revela una dirección interna", "info", "confirmada", nombre,
                descripcion="El nombre resuelve a una IP privada. Ayuda a dibujar la red interna y, si es 127.0.0.1, puede facilitar ataques a cookies del dominio.",
                evidencia=f"{nombre} → {ficha['ips'][0]} (no se ha tocado: añade la IP al alcance si es intencionado)",
                reproducir=f"dig +short {nombre}", remedio="Sirve esos nombres solo desde el DNS interno."))
    if respuesta.inexistente and ficha["cname"]:
        _colgante(ctx, nombre, ficha["cname"])


def _resolver_conocidos(ctx: Contexto, nombres: list[str]) -> None:
    mudos = 0
    for nombre, (respuesta, comodin) in ctx.paralelo(lambda n: _resolver_uno(ctx, n), nombres, HILOS_DNS, "resolviendo"):
        if respuesta is None:
            mudos += 1
            continue
        _anotar_respuesta(ctx, nombre, respuesta)
        ctx.estado.subdominios[nombre]["comodin"] = comodin
    if mudos:
        ctx.nota(f"Sin respuesta DNS para {cuenta(mudos, 'nombre', 'nombres')}: se agotó el tiempo y puede haber ahí algo que no se ve.")


def _resolver_uno(ctx: Contexto, nombre: str) -> tuple[RespuestaDNS | None, bool]:
    respuesta = _consultar(ctx, nombre)
    return respuesta, bool(respuesta and respuesta.registros and nombre.count(".") > 1 and _es_comodin(ctx, nombre, respuesta))


def resolver_nuevos(ctx: Contexto, nombres: list[str]) -> None:
    """Para nombres que aparecen en fases posteriores: certificados, JavaScript…"""
    _resolver_conocidos(ctx, nombres)
    completar_ips(ctx)


def _probar_candidatos(ctx: Contexto, candidatos: list[str], fuente: str) -> int:
    pendientes = sorted({c for c in candidatos if c not in ctx.estado.subdominios and ctx.alcance.permite(c)})
    encontrados = 0
    for nombre, (respuesta, comodin) in ctx.paralelo(lambda n: _resolver_uno(ctx, n), pendientes, HILOS_DNS, fuente):
        if respuesta and respuesta.registros and not comodin:
            anotar_nombre(ctx, nombre, fuente)
            _anotar_respuesta(ctx, nombre, respuesta)
            encontrados += 1
    return encontrados


def _nombres_inversos(ctx: Contexto) -> None:
    direcciones = [str(ip) for red in ctx.alcance.redes() for ip in red if ctx.alcance.permite(str(ip))]

    def inverso(ip: str) -> list[str]:
        try:
            return ctx.resolutor.consultar(ipaddress.ip_address(ip).reverse_pointer, "PTR").valores("PTR")
        except ErrorDNS:
            return []
    nuevos = [n for _, nombres in ctx.paralelo(inverso, direcciones, HILOS_DNS, "DNS inverso") for n in nombres if anotar_nombre(ctx, n, "DNS inverso")]
    _resolver_conocidos(ctx, nuevos)


# ---- candidatos ------------------------------------------------------------

def palabras(ctx: Contexto) -> list[str]:
    """Primeras partes de nombre que probar, de la más a la menos corriente."""
    todas = resources.files("ojodedios").joinpath("datos/subdominios.txt").read_text(encoding="utf-8").split()
    if ctx.opciones.externas:
        listas = ["subdomains-top1million-20000.txt", "subdomains-spanish.txt"] if ctx.profundo else ["subdomains-top1million-5000.txt"]
        for lista in listas:
            if (SECLISTS / lista).is_file():
                todas += (SECLISTS / lista).read_text(encoding="utf-8", errors="replace").split()
    return list(dict.fromkeys(p.lower() for p in todas if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,60}", p) and not p.endswith((".", "-"))))


def _permutaciones(ctx: Contexto, raices: list[str]) -> list[str]:
    tope = 15_000 if ctx.profundo else 1_500
    propuestas: dict[str, None] = {}
    for nombre, ficha in ctx.estado.subdominios.items():
        if not ficha["ips"] or ficha["comodin"] or nombre in raices or nombre.count(".") < 2:
            continue
        etiqueta, resto = nombre.split(".", 1)
        for afijo in AFIJOS:
            if afijo != etiqueta:
                for variante in (f"{afijo}-{etiqueta}", f"{etiqueta}-{afijo}", f"{afijo}.{etiqueta}"):
                    propuestas[f"{variante}.{resto}"] = None
        if m := re.fullmatch(r"(.*?)(\d{1,3})", etiqueta):
            for n in range(max(0, int(m[2]) - 2), int(m[2]) + 4):
                propuestas[f"{m[1]}{n:0{len(m[2])}d}.{resto}"] = None
    if len(propuestas) > tope:
        ctx.nota(f"Se probaron {tope} permutaciones de subdominios de {len(propuestas)} posibles{'' if ctx.profundo else '; usa --profundo para más'}.")
    return list(propuestas)[:tope]


# ---- hallazgos -------------------------------------------------------------

def _colgante(ctx: Contexto, nombre: str, cadena: list[str]) -> None:
    destino = cadena[-1]
    servicio = servicio_de(destino)
    base = dominio_registrable(destino)
    sin_registrar = False
    if servicio is None:
        try:
            sin_registrar = ctx.resolutor.consultar(base, "NS").inexistente
        except ErrorDNS:
            pass
    if servicio and servicio.sin_dns:
        severidad, confianza, motivo = "alta", "probable", f"El destino ya no existe en {servicio.nombre} y cualquiera podría volver a crearlo."
    elif sin_registrar:
        severidad, confianza, motivo = "alta", "probable", f"El dominio {base} no parece registrado: quien lo compre controla el subdominio."
    else:
        severidad, confianza, motivo = "baja", "revisar", "El destino del CNAME no existe. Comprueba si alguien podría reclamarlo."
    ctx.hallazgo(Hallazgo(
        "toma-de-subdominio", "Posible toma de control de subdominio", severidad, confianza, nombre, descripcion=motivo,
        evidencia=f"{nombre} → {' → '.join(cadena)} → NXDOMAIN", reproducir=f"dig {nombre}",
        remedio="Borra el registro CNAME o vuelve a crear el recurso de destino.", referencias=[REFERENCIA]))


def no_existe(ctx: Contexto, zona: str) -> bool:
    """El DNS dice que no hay tal dominio. Si no contesta, no se sabe y es que no."""
    try:
        return ctx.resolutor.consultar(zona, "NS").inexistente
    except ErrorDNS:
        return False


def _revisar_zona(ctx: Contexto, zona: str) -> None:
    def valores(nombre: str, tipo: str) -> list[str] | None:
        """None si el DNS no contestó, que no es lo mismo que no tener el registro."""
        try:
            respuesta = ctx.resolutor.consultar(nombre, tipo)
        except ErrorDNS:
            return None
        return respuesta.valores(tipo) if respuesta.concluyente else None

    if no_existe(ctx, zona):
        if not any(f["ips"] for n, f in ctx.estado.subdominios.items() if n == zona or n.endswith(f".{zona}")):
            ctx.nota(f"{zona} no existe en el DNS: comprueba que está bien escrito en el alcance.")
        return
    datos = {t.lower(): valores(zona, t) for t in ("NS", "MX", "TXT", "CAA")} | {"dmarc": valores(f"_dmarc.{zona}", "TXT")}
    ctx.estado.raices[zona] = datos
    probar_transferencia(ctx, zona, datos["ns"] or [])
    if datos["txt"] is None or datos["dmarc"] is None:
        ctx.nota(f"No se sabe si {zona} protege su correo: el DNS no contestó.")
        return

    spf = [t for t in datos["txt"] if t.lower().startswith("v=spf1")]
    dmarc = [t for t in datos["dmarc"] if t.lower().startswith("v=dmarc1")]
    sin_politica = not dmarc or re.search(r"\bp\s*=\s*none", dmarc[0], re.I)
    spf_abierto = not spf or re.search(r"[+?]all\b", spf[0], re.I)
    if sin_politica:
        ctx.hallazgo(Hallazgo(
            "correo-suplantable", "El dominio permite suplantar su correo", "baja" if spf_abierto else "info", "confirmada", zona,
            descripcion="Sin una política DMARC que rechace, muchos servidores aceptan correo falso en nombre del dominio. Bastantes programas lo excluyen: mira la política.",
            evidencia=f"SPF: {spf[0] if spf else 'no hay'}; DMARC: {dmarc[0] if dmarc else 'no hay'}",
            reproducir=f"dig +short TXT {zona}; dig +short TXT _dmarc.{zona}", remedio="Publica SPF con «-all» y DMARC con «p=reject»."))


def probar_transferencia(ctx: Contexto, zona: str, servidores: list[str], puerto: int = 53) -> set[str]:
    """AXFR, solo contra servidores de nombres que estén dentro del alcance."""
    nombres: set[str] = set()
    for servidor in servidores:
        if not ctx.alcance.permite(servidor, puerto):
            continue
        try:
            ips = [servidor] if es_ip(servidor) else [ip for ip in ctx.resolutor.ips(servidor) if ctx.alcance.permite_ip(ip)]
        except ErrorDNS:
            continue
        registros = ctx.resolutor.transferencia(zona, ips[0], puerto) if ips else []
        if not registros:
            continue
        ctx.hallazgo(Hallazgo(
            "transferencia-de-zona", "El servidor DNS entrega la zona completa", "media", "confirmada", servidor, parametro=zona,
            descripcion="Cualquiera puede descargar todos los registros del dominio, incluidos nombres internos.",
            evidencia=f"{len(registros)} registros, por ejemplo: " + ", ".join(sorted({r.nombre for r in registros})[:6]),
            reproducir=f"dig AXFR {zona} @{servidor}", remedio="Limita las transferencias a los servidores secundarios."))
        for r in registros:
            if ctx.alcance.permite(r.nombre):
                nombres.add(r.nombre)
                anotar_nombre(ctx, r.nombre, "transferencia de zona")
    if nombres:
        _resolver_conocidos(ctx, sorted(nombres))
    return nombres


# ---- direcciones -----------------------------------------------------------

def completar_ips(ctx: Contexto) -> None:
    """Agrupa los nombres por IP y averigua de quién es cada una."""
    for nombre, ficha in ctx.estado.subdominios.items():
        for ip in ficha["ips"]:
            datos = ctx.estado.ips.setdefault(ip, {"nombres": [], "asn": "", "organizacion": "", "proveedor": "", "cdn": False, "puertos": {}})
            if nombre not in datos["nombres"]:
                datos["nombres"].append(nombre)
            if not datos["proveedor"]:
                datos["proveedor"], datos["cdn"] = proveedor(ficha["cname"])
    pendientes = [ip for ip, d in ctx.estado.ips.items() if not d["asn"] and ipaddress.ip_address(ip).is_global]
    for ip, (asn, organizacion) in ctx.paralelo(lambda ip: _asn(ctx, ip), pendientes, HILOS_DNS):
        datos = ctx.estado.ips[ip]
        datos["asn"], datos["organizacion"] = asn, organizacion
        if not datos["proveedor"]:
            datos["proveedor"], datos["cdn"] = proveedor([], asn)


def _asn(ctx: Contexto, ip: str) -> tuple[str, str]:
    """Servicio público de Team Cymru, que contesta por DNS."""
    sufijo, zona = (".ip6.arpa", "origin6.asn.cymru.com") if ":" in ip else (".in-addr.arpa", "origin.asn.cymru.com")
    inverso = ipaddress.ip_address(ip).reverse_pointer.removesuffix(sufijo)
    try:
        origen = ctx.resolutor.consultar(f"{inverso}.{zona}", "TXT").valores("TXT")
        asn = origen[0].split("|")[0].split()[0] if origen else ""
        nombre = ctx.resolutor.consultar(f"AS{asn}.asn.cymru.com", "TXT").valores("TXT") if asn else []
        return asn, nombre[0].split("|")[-1].strip() if nombre else ""
    except (ErrorDNS, IndexError):
        return "", ""
