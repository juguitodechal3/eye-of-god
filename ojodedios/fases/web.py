"""Qué hay detrás de cada puerto web, con qué está hecho y qué dice su certificado."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from ..alcance import es_ip
from ..analisis.html import leer_pagina
from ..analisis.js import nombres_en_texto
from ..analisis.web import huella_cuerpo, huella_favicon
from ..firmas.tecnologias import CDN, CORTAFUEGOS, VERSION_EN, detectar
from ..modelo import TODO, Hallazgo, cuenta, limpiar, orden_curl
from ..motor import Contexto
from ..red import ErrorPeticion, Respuesta
from . import virtuales
from .comun import anotar_nombre, base_de, direccion_base, webs_principales
from .dns import resolver_nuevos
from .puertos import SERVICIOS
from .servicios import preguntar_a_su_dns

PUERTOS_TLS = {443, 2083, 2087, 2096, 4443, 6443, 7443, 8443, 8834, 9443, 10250, 10443}
CON_API_WEB = {2375, 2379, 5984, 5985, 6443, 9200}
NO_WEB = set(SERVICIOS) - CON_API_WEB
MINIMO_PARA_AGRUPAR = 512
MINIMO_EN_EL_MISMO_PUERTO = 64
MAXIMO_POR_COMODIN = {"normal": 25, "profundo": 250}
MAXIMO_SIN_ESCANEAR = 256
VUELTAS = 3

Destino = tuple[str, int]


def ejecutar(ctx: Contexto) -> str:
    resolver_nuevos(ctx, virtuales.apuntados(ctx))
    for _ in range(VUELTAS):  # los certificados y las portadas descubren nombres nuevos
        if not sondear_pendientes(ctx):
            break
    if ctx.estado.hecha("servicios") and preguntar_a_su_dns(ctx):  # por los dominios que acaba de contar una web
        sondear_pendientes(ctx)
    if virtuales.buscar(ctx):
        sondear_pendientes(ctx)
    _avisar_de_salidas(ctx)
    _agrupar_clones(ctx)
    principales = webs_principales(ctx)
    for base, favicon in ctx.paralelo(lambda b: _favicon(ctx, b), principales, titulo="iconos"):
        ctx.estado.webs[base]["favicon"] = favicon
    _revisar_tls(ctx)
    _revisar_cabeceras(ctx, principales)
    return f"{cuenta(len(ctx.estado.webs), 'sitio web', 'sitios web')}, {cuenta(len(principales), 'distinto', 'distintos')}"


def sondear_pendientes(ctx: Contexto) -> list[str]:
    """Visita lo que aún no se ha visitado y resuelve los nombres que aparezcan."""
    ctx.sondeados |= {(w["host"], w["puerto"]) for w in ctx.estado.webs.values()}
    objetivos = [d for d in _objetivos(ctx) if d not in ctx.sondeados]
    ctx.sondeados.update(objetivos)
    nuevas, descubiertos = [], []
    for _, resultado in ctx.paralelo(lambda d: sondear(ctx, *d), objetivos, titulo="sondeando"):
        if resultado is None:
            continue
        base, ficha, nombres = resultado
        ctx.estado.webs[base] = ficha
        nuevas.append(base)
        propia = ficha["host"] if es_ip(ficha["host"]) else ctx.alcance.ip_de(ficha["host"])  # IP del alcance que habla por sí misma
        descubiertos += [n for fuente, encontrados in nombres.items() for n in sorted(encontrados)
                         if (propia and virtuales.adoptar(ctx, n, propia, fuente)) or anotar_nombre(ctx, n, fuente)]
    if descubiertos:
        resolver_nuevos(ctx, descubiertos)
    return nuevas


def _objetivos(ctx: Contexto) -> list[Destino]:
    destinos: dict[Destino, None] = {}
    por_comodin: dict[str, int] = {}
    tope = MAXIMO_POR_COMODIN.get(ctx.opciones.modo, 25)
    omitidos = 0
    hosts = {n: f["ips"] for n, f in ctx.estado.subdominios.items()}
    hosts |= {ip: [ip] for ip, d in ctx.estado.ips.items() if d["puertos"] and ctx.alcance.permite(ip)}
    if not ctx.estado.hecha("puertos"):  # nadie ha dicho qué tienen abierto las IP del alcance
        sin_mirar = [str(ip) for red in ctx.alcance.redes() for ip in red if ctx.alcance.permite(str(ip))]
        if len(sin_mirar) > MAXIMO_SIN_ESCANEAR:
            ctx.nota(f"Sin la fase de puertos solo se buscaron sitios web en {MAXIMO_SIN_ESCANEAR} de las {len(sin_mirar)} IP del alcance.")
        hosts |= {ip: [ip] for ip in sin_mirar[:MAXIMO_SIN_ESCANEAR]}
    for host, ips in sorted(hosts.items()):
        permitidas = [ip for ip in ips if ctx.alcance.permite_ip(ip)]
        if not permitidas:
            continue
        if ctx.estado.subdominios.get(host, {}).get("comodin"):
            zona = host.split(".", 1)[1]
            por_comodin[zona] = por_comodin.get(zona, 0) + 1
            if por_comodin[zona] > tope:
                omitidos += 1
                continue
        puertos: set[int] = set()
        for ip in permitidas:
            datos = ctx.estado.ips.get(ip, {})
            if datos.get("escaneada"):
                puertos |= {int(p) for p, d in datos["puertos"].items() if int(p) not in NO_WEB or "http" in d["servicio"]}
            else:  # sin escanear o sin nada abierto: se insiste en lo habitual
                puertos |= {80, 443}
        for puerto in sorted(puertos | ctx.alcance.puertos_declarados(host)):
            if ctx.alcance.permite(host, puerto):
                destinos[host, puerto] = None
    if omitidos:
        ctx.nota(f"Sin visitar {cuenta(omitidos, 'nombre', 'nombres')} bajo un DNS comodín (máximo {tope} por zona).")
    return list(destinos)


def sondear(ctx: Contexto, host: str, puerto: int) -> tuple[str, dict, dict[str, set[str]]] | None:
    esquemas = ("https", "http") if puerto in PUERTOS_TLS else ("http", "https")
    for esquema in esquemas:
        base = direccion_base(esquema, host, puerto)
        inicio = base + ctx.alcance.ruta_inicial(host, puerto)
        r = ctx.pedir(inicio, seguir=True)
        if r is None or (esquema == "http" and r.estado == 400 and "https" in r.texto.lower()):
            continue
        return base, *_describir(ctx, base, inicio, host, puerto, esquema, r)
    return None


def _describir(ctx: Contexto, base: str, inicio: str, host: str, puerto: int, esquema: str, r: Respuesta) -> tuple[dict, dict[str, set[str]]]:
    pagina = leer_pagina(r.texto, r.url) if r.es_html else leer_pagina("", r.url)
    tecnologias = detectar(r, pagina)
    final = base_de(r.url)
    if final == base:
        tecnologias |= {t: _preguntar_version(ctx, base, t) for t, version in tecnologias.items() if not version and t in VERSION_EN}
    ficha = {
        "host": host, "puerto": puerto, "esquema": esquema, "inicio": r.url if final == base else inicio, "ip": r.ip,
        "estado": r.estado, "titulo": limpiar(pagina.titulo, 120), "tipo": r.tipo, "tamano": len(r.cuerpo), "ms": r.ms,
        "servidor": limpiar(r.cabecera("server"), 80), "tecnologias": {k: limpiar(v, 40) for k, v in sorted(tecnologias.items())},
        "cortafuegos": sorted(CORTAFUEGOS & set(tecnologias)), "cdn": sorted(CDN & set(tecnologias)),
        "redirige": r.url if final != base else r.fuera, "huella": huella_cuerpo(r.texto, host),
        "icono": pagina.icono or f"{base}/favicon.ico", "favicon": None, "certificado": r.certificado if final == base else None,
        "faltan": _cabeceras_ausentes(r) if r.es_html else [],
    }
    visible = "\n".join([r.texto[:500_000], *(v for _, v in r.cabeceras)])
    certificado = (r.certificado or {}).get("nombres", [])
    destino = urlsplit(ficha["redirige"]).hostname
    return ficha, {"redirección": {destino} if destino else set(), "certificado": {n.removeprefix("*.") for n in certificado},
                   "web": nombres_en_texto(visible, ctx.alcance.zonas()), virtuales.MENCION: virtuales.mencionados(r, pagina)}


def _preguntar_version(ctx: Contexto, base: str, tecnologia: str) -> str:
    ruta, patron = VERSION_EN[tecnologia]
    r = ctx.pedir(base + ruta)
    m = patron.search(r.texto) if r and r.estado == 200 and not r.es_html else None
    return m[1] if m else ""


def _avisar_de_salidas(ctx: Contexto) -> None:
    salidas = [f"{base} → {w['redirige']}" for base, w in ctx.estado.webs.items() if w["redirige"] and not ctx.alcance.permite_url(w["redirige"])]
    if salidas:
        ctx.nota(f"{cuenta(len(salidas), 'sitio redirige', 'sitios redirigen')} fuera del alcance y no se sigue: {'; '.join(salidas[:5])}{f'; y {len(salidas) - 5} más' if len(salidas) > 5 else ''}. Si es del programa, añádelo.")


def _cabeceras_ausentes(r: Respuesta) -> list[str]:
    csp = r.cabecera("content-security-policy")
    faltan = []
    if r.url.startswith("https") and not r.cabecera("strict-transport-security"):
        faltan.append("Strict-Transport-Security")
    if not csp:
        faltan.append("Content-Security-Policy")
    if not r.cabecera("x-frame-options") and "frame-ancestors" not in csp:
        faltan.append("X-Frame-Options")
    if "nosniff" not in r.cabecera("x-content-type-options").lower():
        faltan.append("X-Content-Type-Options")
    return faltan


def _agrupar_clones(ctx: Contexto) -> None:
    """Muchos subdominios sirven la misma página; basta analizar uno a fondo.

    Las páginas de error o casi vacías no se agrupan entre hosts: el mismo «404»
    de fábrica puede esconder aplicaciones muy distintas.
    """
    primeros: dict[tuple, str] = {}
    for base, w in ctx.estado.webs.items():
        w.pop("clon_de", None)
        segura = direccion_base("https", w["host"], 443)
        gemela = ctx.estado.webs.get(segura) if w["puerto"] == 80 else None
        if gemela and not w["redirige"] and all(w[k] == gemela[k] for k in ("estado", "titulo", "huella")):
            w["clon_de"] = segura
            continue
        if w["estado"] == 200 and not w["redirige"]:
            iguales = []
            if w["tamano"] >= MINIMO_PARA_AGRUPAR:
                iguales.append((w["titulo"], w["huella"]))
            if w["tamano"] >= MINIMO_EN_EL_MISMO_PUERTO and w.get("ip"):  # un servicio que contesta lo mismo lo llamen como lo llamen
                iguales.append((w["titulo"], w["huella"], w["ip"], w["puerto"]))
            primero = next((primeros[i] for i in iguales if i in primeros), base)
            if primero != base:
                w["clon_de"] = primero
            else:
                primeros.update(dict.fromkeys(iguales, base))


def _favicon(ctx: Contexto, base: str) -> int | None:
    icono = ctx.estado.webs[base]["icono"]
    r = ctx.pedir(icono, seguir=True) if ctx.alcance.permite_url(icono) else None
    if r is None or r.estado != 200 or not r.cuerpo or r.es_html or r.truncado:
        return None
    return huella_favicon(r.cuerpo)


# ---- hallazgos -------------------------------------------------------------

def _revisar_tls(ctx: Contexto) -> None:
    def examinar(base: str) -> dict | None:
        w = ctx.estado.webs[base]
        try:
            return ctx.cliente.examinar_tls(w["host"], w["puerto"])
        except ErrorPeticion:
            return None

    pronto = (datetime.now(timezone.utc) + timedelta(days=14)).strftime("%Y-%m-%dT%H:%M:%SZ")
    seguras = [b for b, w in ctx.estado.webs.items() if w["esquema"] == "https" and w["certificado"]]
    for base, examen in ctx.paralelo(examinar, seguras, titulo="certificados"):
        certificado = ctx.estado.webs[base]["certificado"]
        certificado.update(examen or {"problema": "", "obsoleta": ""})
        destino = f"{ctx.estado.webs[base]['host']}:{ctx.estado.webs[base]['puerto']}"
        problema = certificado["problema"] or ("caduca en menos de 14 días" if certificado["hasta"] < pronto else "")
        if problema:
            ctx.hallazgo(Hallazgo(
                "certificado", f"Certificado con problemas: {problema}", "baja" if problema == "caducado" else "info", "confirmada", base, url=base,
                evidencia=f"CN={certificado['cn']}; emisor {certificado['emisor']}; caduca {certificado['hasta']}",
                reproducir=f"openssl s_client -connect {destino} -servername {ctx.estado.webs[base]['host']}", remedio="Instala un certificado válido para ese nombre."))
        if certificado["obsoleta"]:
            ctx.hallazgo(Hallazgo(
                "tls-obsoleto", f"Acepta {certificado['obsoleta']}, una versión retirada", "info", "confirmada", base, url=base,
                evidencia=f"negoció {certificado['obsoleta']}", reproducir=f"nmap --script ssl-enum-ciphers -p {ctx.estado.webs[base]['puerto']} {ctx.estado.webs[base]['host']}",
                remedio="Deja activos solo TLS 1.2 y 1.3."))


def _revisar_cabeceras(ctx: Contexto, principales: list[str]) -> None:
    """Un único hallazgo para todo el programa: es higiene, no un fallo por sitio."""
    sin = {base: w["faltan"] for base, w in ctx.estado.webs.items() if base in principales and w["faltan"] and w["estado"] < 400}
    if sin:
        ejemplos = "; ".join(f"{base}: {', '.join(faltan)}" for base, faltan in sorted(sin.items())[:5])
        ctx.hallazgo(Hallazgo(
            "cabeceras", f"Faltan cabeceras de seguridad en {cuenta(len(sin), 'sitio', 'sitios')}", "info", "confirmada", TODO,
            descripcion="La mayoría de programas no paga por esto si no va acompañado de un impacto demostrable.",
            evidencia=ejemplos, reproducir=orden_curl(next(iter(sorted(sin)))), remedio="Añade las cabeceras en el servidor o en la CDN."))
