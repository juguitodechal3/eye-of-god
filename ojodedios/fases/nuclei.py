"""Miles de comprobaciones de la comunidad, si nuclei está instalado."""

from __future__ import annotations

import json
import math
import re
import tempfile
import time
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from urllib.parse import urlsplit

from .. import externas, plantillas
from ..modelo import SEVERIDADES, Hallazgo, cuenta, limpiar, numero, para_pegar
from ..motor import Contexto, Omitida
from ..pasarela import Pasarela
from ..plantillas import Plantilla
from . import llamadas
from .comun import base_de, webs_principales

SEVERIDAD = {"critical": "critica", "high": "alta", "medium": "media", "low": "baja"}
HORAS = {"normal": 2, "profundo": 8}
# Los que tienen tantas plantillas que merece la pena preguntar antes: (etiquetas, dónde mirar, qué se vería).
FAMILIAS = {"WordPress": ({"wordpress", "wp", "wp-plugin", "wp-theme", "wpscan"}, "/wp-login.php", "wp-"), "Joomla": ({"joomla"}, "/administrator/", "joomla")}
GENERICAS = {"microsoft", "server", "http", "https", "httpd", "web", "open", "source", "service", "key", "value", "store", "amazon", "aws", "ui", "the", "ssl", "tcp",
             "network", "detect", "panel", "tech", "login", "simple", "made", "cms", "file", "database"}
ALIAS = {"Spring Boot": ("springboot", "spring"), "ASP.NET": ("aspnet", "asp", "iis"), "Next.js": ("nextjs",), "F5 BIG-IP": ("bigip", "f5"), "Java Servlet": ("tomcat", "java"),
         "Amazon S3": ("s3", "bucket"), "HttpFileServer": ("rejetto", "hfs"), "Microsoft Windows Active Directory LDAP": ("ldap",)}
OAST = ("oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me")  # los que usa nuclei para fallos a ciegas


@dataclass(frozen=True)
class Tanda:
    clave: str
    titulo: str
    objetivos: list[str]
    plantillas: list[Plantilla]
    toca: bool = False  # cambia cosas: solo a redes privadas
    propias: dict[str, tuple[str, Hallazgo]] = field(default_factory=dict)  # las escritas aquí: su nombre → qué dicen y con qué se queda si aciertan


def ejecutar(ctx: Contexto) -> str:
    if not ctx.opciones.externas or not externas.instalada("nuclei"):
        motivo = "nuclei no está instalado" if ctx.opciones.externas else "escaneo sin herramientas externas"
        ctx.nota(f"No se pasaron las plantillas de nuclei ({motivo}): faltan miles de comprobaciones de CVE concretos.")
        raise Omitida(motivo)
    bases, servicios = _aptos(ctx), _servicios(ctx)
    if not bases and not servicios:
        return "no hay sitios web ni servicios que comprobar"
    raiz = plantillas.carpeta(_preguntar(ctx, "-duc", "-tv"), plantillas.PAQUETE)
    if raiz is None:
        ctx.nota("nuclei está instalado pero no tiene plantillas, así que no comprobó nada. Descárgalas con: nuclei -update-templates")
        raise Omitida("nuclei no tiene plantillas")

    ayuda, acaba = _preguntar(ctx, "-h"), time.monotonic() + HORAS.get(ctx.opciones.modo, 2) * 3600
    encontrados, fallos, cuentas, freno = 0, [], Counter(), 1.0
    todas = _escritas_aqui(ctx, bases) + _repartir(ctx, bases, servicios, plantillas.elegir(raiz)) + (_las_que_tocan(ctx, bases, servicios, plantillas.elegir(raiz, tocan=True)) if ctx.opciones.tocar else [])
    tandas = [t for t in todas if (t.plantillas or t.propias) and f"nuclei:{t.clave}" not in ctx.estado.trozos]
    for tanda in tandas:
        if tanda.toca:
            ctx.nota(f"nuclei hizo pruebas que cambian cosas en {', '.join(tanda.objetivos[:5])}: puede haber dejado ficheros o cuentas de prueba. Si es un laboratorio, reinicia la máquina al acabar.")
        resultado = _pasar(ctx, tanda, ayuda, freno, acaba - time.monotonic())
        encontrados += resultado.encontrados
        cuentas.update(resultado.cuentas)
        if resultado.agotada:
            ctx.nota("nuclei agotó su tiempo; sus resultados son parciales.")
            break
        if resultado.fallo:
            fallos.append(resultado.fallo)
        else:
            ctx.estado.trozos.append(f"nuclei:{tanda.clave}")
        if resultado.cuentas["errors"] * 5 > resultado.cuentas["requests"]:
            freno /= 2
    if fallos and len(fallos) == len(tandas):
        raise RuntimeError(f"nuclei terminó con error: {fallos[0]}")
    if cuentas["errors"] * 5 > cuentas["requests"]:
        ctx.nota(f"nuclei no obtuvo respuesta en {cuentas['errors']} de {cuentas['requests']} peticiones: quizá algo lo bloqueó, y sus resultados están incompletos.")
    equipos = len({host for host, _ in servicios})
    donde = " y ".join(x for x in (cuenta(len(bases), "sitio", "sitios") if bases or not equipos else "", f"los servicios de {cuenta(equipos, 'equipo', 'equipos')}" if equipos else "") if x)
    return f"{cuenta(encontrados, 'resultado', 'resultados')} en {donde}" + (f", unas {numero(cuentas['requests'])} peticiones" if cuentas["requests"] else "")


@dataclass
class _Resultado:
    encontrados: int = 0
    cuentas: Counter = field(default_factory=Counter)
    fallo: str = ""
    agotada: bool = False


def _pasar(ctx: Contexto, tanda: Tanda, ayuda: str, freno: float, segundos: float) -> _Resultado:
    r, ultimo = _Resultado(), {}

    def resultado(linea: str) -> None:
        r.encontrados += _anotar(ctx, linea, tanda.propias)

    cifrados = {(w["ip"], w["puerto"]) for w in ctx.estado.webs.values() if w.get("esquema") == "https" and w.get("ip")}
    with tempfile.TemporaryDirectory() as carpeta, Pasarela(ctx.cliente, OAST if ctx.opciones.oast else (), cifrados=cifrados, solo_privadas=tanda.toca) as pasarela:
        orden = _orden(ctx, tanda, pasarela, ayuda, freno, Path(carpeta))
        salida = ctx.externa(orden, max(1, segundos), resultado, lambda linea: ultimo.update(_avance(ctx, tanda.titulo, linea)))
    if pasarela.rechazos:
        ctx.registro.info("nuclei no pudo ir a: %s", ", ".join(sorted(pasarela.rechazos)[:50]))
    r.cuentas.update({k: ultimo.get(k, 0) for k in ("requests", "errors")})
    r.agotada = salida.agotada
    if salida.codigo and not salida.agotada and not r.encontrados:
        r.fallo = limpiar(" ".join(l for l in salida.error.splitlines() if not l.startswith("{"))[-300:])
        ctx.registro.info("%s: nuclei terminó con error: %s", tanda.titulo, r.fallo)
    return r


# ---- qué se pasa, a quién y en qué orden -------------------------------------

def _escritas_aqui(ctx: Contexto, bases: list[str]) -> list[Tanda]:
    """Son pocas y miran lo que solo se sabe de este sitio: van antes que nada."""
    return [Tanda(f"llamadas:{b}", "nuclei: que el servidor llame", [b], [], propias=propias) for b in bases if (propias := llamadas.para_nuclei(ctx, b))]


def _repartir(ctx: Contexto, bases: list[str], servicios: dict[tuple[str, int], dict], elegidas: list[Plantilla]) -> list[Tanda]:
    """Primero lo que encaja con lo que se ha encontrado, después lo grave y al final el resto: si se corta, que sea por lo que menos importa."""
    todas = {e for p in elegidas for e in p.etiquetas}
    de_red, de_web = [p for p in elegidas if p.puertos], [p for p in elegidas if not p.puertos]

    abiertos = {puerto for _, puerto in servicios}
    tandas = [Tanda("servicios", "nuclei: servicios", sorted({host for host, _ in servicios}), [p for p in de_red if p.puertos & abiertos])]
    raros: dict[tuple[Plantilla, ...], list[str]] = {}  # un Redis en el 7000: se le dice a nuclei a qué puerto ir
    for (host, puerto), datos in servicios.items():
        suyas = _nombres([datos["servicio"], datos["producto"]], todas)
        if propias := tuple(p for p in de_red if puerto not in p.puertos and p.etiquetas & suyas):
            raros.setdefault(propias, []).append(f"{host}:{puerto}")
    tandas += [Tanda(f"servicios:{','.join(donde)}", "nuclei: servicios en otros puertos", donde, list(propias)) for propias, donde in raros.items()]
    if not bases:
        return tandas

    for nombre, (etiquetas, ruta, senal) in FAMILIAS.items():
        familia = [p for p in de_web if p.etiquetas & etiquetas]
        de_web = [p for p in de_web if not p.etiquetas & etiquetas]
        if familia:
            con = [b for b in bases if nombre in ctx.estado.webs[b].get("tecnologias", {}) or _puede_ser(ctx, b + ruta, senal)]
            tandas.append(Tanda(nombre, f"nuclei: {nombre}", con, familia if con else []))
    suyas = _nombres([t for b in bases for t in ctx.estado.webs[b].get("tecnologias", {})], todas)
    cves = {c["id"] for producto in ctx.estado.cves for c in producto["lista"]}
    encajan = [p for p in de_web if p.etiquetas & suyas or p.ident in cves]
    demas = [p for p in de_web if not (p.etiquetas & suyas or p.ident in cves)]
    return [*tandas[:1], Tanda("suyas", "nuclei: lo que encaja", bases, encajan), *tandas[1:],
            Tanda("graves", "nuclei: lo más grave", bases, [p for p in demas if p.grave]), Tanda("resto", "nuclei: el resto", bases, [p for p in demas if not p.grave])]


def _las_que_tocan(ctx: Contexto, bases: list[str], servicios: dict[tuple[str, int], dict], elegidas: list[Plantilla]) -> list[Tanda]:
    """Van al final: si algo se estropea, que ya esté todo mirado."""
    cerca = [b for b in bases if ctx.se_toca(ctx.estado.webs[b].get("ip", ""))]
    suyos = {(host, puerto) for ip, datos in ctx.estado.ips.items() if ctx.se_toca(ip) for host, puerto in servicios if host in (ip, *datos.get("nombres", []))}
    puertos = {puerto for _, puerto in suyos}
    return [Tanda("tocan:servicios", "nuclei: servicios, lo que cambia cosas", sorted({host for host, _ in suyos}), [p for p in elegidas if p.puertos & puertos], toca=True),
            Tanda("tocan", "nuclei: lo que cambia cosas", cerca, [p for p in elegidas if not p.puertos] if cerca else [], toca=True)]


def _servicios(ctx: Contexto) -> dict[tuple[str, int], dict]:
    """(por dónde se puede llamar a ese equipo, puerto) → qué hay, de los puertos abiertos."""
    encontrados = {}
    for ip, datos in ctx.estado.ips.items():
        for puerto, servicio in datos.get("puertos", {}).items():
            if host := next((h for h in (ip, *datos.get("nombres", [])) if ctx.alcance.permite(h, int(puerto))), ""):
                encontrados[host, int(puerto)] = servicio
    return encontrados


def _nombres(cosas: list[str], etiquetas: set[str]) -> set[str]:
    """Las etiquetas con las que nuclei llama a esos programas: «Apache Tomcat» es «tomcat»; «Microsoft IIS», «iis» y no todo lo de Microsoft."""
    posibles = set()
    for cosa in cosas:
        palabras = re.findall(r"[a-z0-9]+", cosa.lower())
        posibles |= {"-".join(palabras), "".join(palabras), *ALIAS.get(cosa, ()), *(p for p in palabras if len(p) > 2 and p not in GENERICAS)}
    return posibles & etiquetas


def _puede_ser(ctx: Contexto, url: str, senal: str) -> bool:
    """¿Puede haber ahí ese gestor de contenidos? Solo se descarta si contesta con claridad que no."""
    r = ctx.pedir(url)
    if r is None or r.estado in (401, 403, 429) or r.estado >= 500:
        return True
    return r.estado not in (404, 410) and senal in (r.texto + r.destino).lower()


def _aptos(ctx: Contexto) -> list[str]:
    """nuclei elige las rutas por su cuenta: no recibe sitios donde haya alguna vetada."""
    aptos, vetados = [], []
    for base in webs_principales(ctx):
        w = ctx.estado.webs[base]
        (vetados if ctx.alcance.limita_rutas(w["host"], w["puerto"]) else aptos).append(base)
    if vetados:
        ctx.nota(f"nuclei no se pasó por {', '.join(vetados[:5])}{f' y {len(vetados) - 5} más' if len(vetados) > 5 else ''}: el alcance veta allí rutas, y no sabría respetarlo.")
    return aptos


def _preguntar(ctx: Contexto, *opciones: str) -> str:
    salida = externas.ejecutar(["nuclei", *opciones], 30, ctx.cancelado)
    return salida.texto + salida.error


def _orden(ctx: Contexto, tanda: Tanda, pasarela: Pasarela, ayuda: str, freno: float, carpeta: Path) -> list[str]:
    def fichero(nombre: str, lineas: list) -> str:
        (carpeta / nombre).write_text("".join(f"{linea}\n" for linea in lineas), encoding="utf-8")
        return str(carpeta / nombre)

    rutas = [fichero(f"{ident}.yaml", [texto]) for ident, (texto, _) in tanda.propias.items()] or [p.ruta for p in tanda.plantillas]
    # Todo lo que envíe pasa por la pasarela, que aplica el alcance; por eso puede seguir redirecciones y probar otros puertos.
    orden = ["nuclei", "-l", fichero("objetivos.txt", tanda.objetivos), "-t", fichero("plantillas.txt", rutas), "-etags", ",".join(plantillas.PARA_TOCAR if tanda.toca else plantillas.ETIQUETAS),
             "-p", pasarela.proxy, "-r", fichero("dns.txt", [pasarela.dns]),
             "-jsonl", "-silent", "-nc", "-duc", "-ot", "-stats", "-sj", "-si", "5", "-c", str(_a_la_vez(ctx, tanda.objetivos)), "-bs", str(min(25, max(5, len(tanda.objetivos)))),
             "-mhe", "200", *_ritmo(ctx, tanda.objetivos, ayuda, freno)]
    for nombre, valor in ctx.cliente.cabeceras.items():
        if nombre.lower() not in ("accept", "accept-encoding"):
            orden += ["-H", f"{nombre}: {valor}"]
    if not ctx.opciones.oast:
        orden.append("-ni")
    return orden


def _a_la_vez(ctx: Contexto, objetivos: list[str]) -> int:
    """Cuántas plantillas en marcha hacen falta para llegar al ritmo: con una VPN lejana, casi todas están esperando respuesta."""
    tardan = [ctx.estado.webs[o]["ms"] for o in objetivos if ctx.estado.webs.get(o, {}).get("ms")] or [100]
    return min(150, max(10, math.ceil(ctx.opciones.ritmo * sum(tardan) / len(tardan) / 1000 * 2)))


def _ritmo(ctx: Contexto, objetivos: list[str], ayuda: str, freno: float) -> list[str]:
    """Una petición cada tanto: si se le dan 50 por segundo, las suelta de golpe.

    nuclei cuenta por sitio, pero quien aguanta las peticiones es el servidor, que puede tener varios.
    """
    ritmo = ctx.opciones.ritmo * freno
    if "-rate-limit-duration" not in ayuda:
        return ["-rl", str(max(1, int(ritmo)))]
    por_sitio = ["-per-host-rate-limit"] if "-per-host-rate-limit" in ayuda else []
    hosts = [ctx.estado.webs[o]["host"] if o in ctx.estado.webs else o.rpartition(":")[0] or o for o in objetivos]
    sitios = max(Counter(map(ctx.cliente.servidor, hosts)).values()) if por_sitio else 1
    return ["-rl", "1", "-rld", f"{math.ceil(sitios * 1_000_000 / ritmo)}us", *por_sitio]


def _avance(ctx: Contexto, titulo: str, linea: str) -> dict[str, int]:
    """Enseña por dónde va y devuelve sus cuentas. Lo que no sean cuentas se ignora."""
    try:
        datos = {k: int(v) for k, v in json.loads(linea).items() if k in ("requests", "total", "rps", "errors")}
        minutos = round((datos["total"] - datos["requests"]) / datos["rps"] / 60) if datos["rps"] else 0
        ctx.consola.avance(titulo, datos["requests"], datos["total"], f"faltan unos {minutos} min" if minutos > 0 else "")
        return datos if "errors" in datos else {}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {}


def _permitido(ctx: Contexto, lugar: str) -> str:
    """Activo al que pertenece el resultado, o vacío si cae fuera del alcance."""
    if lugar.startswith(("http://", "https://")):
        return base_de(lugar) if ctx.alcance.permite_url(lugar) else ""
    host, _, puerto = lugar.partition(":")
    return lugar if ctx.alcance.permite(host, int(puerto) if puerto.isdigit() else None) else ""


def _ya_demostrado(ctx: Contexto, lugar: str, severidad: str) -> bool:
    """Si el Ojo ya confirmó algo igual de grave en esa misma dirección. La portada no cuenta: ahí caben fallos distintos."""
    return urlsplit(lugar).path not in ("", "/") and any(
        h.url == lugar and h.origen == "ojo" and h.confianza == "confirmada" and SEVERIDADES.index(h.severidad) <= SEVERIDADES.index(severidad)
        for h in ctx.estado.hallazgos.values())


def _anotar(ctx: Contexto, linea: str, propias: Mapping[str, tuple[str, Hallazgo]] = MappingProxyType({})) -> bool:
    try:
        r = json.loads(linea)
        info, plantilla, lugar = r["info"], str(r["template-id"]), str(r.get("matched-at") or r.get("host") or "")
    except (ValueError, KeyError, TypeError):
        return False
    if plantilla in propias:
        ctx.hallazgo(propias[plantilla][1])
        return True
    activo, severidad = _permitido(ctx, lugar), SEVERIDAD.get(info.get("severity", ""), "info")
    if not activo or _ya_demostrado(ctx, lugar, severidad):
        return False
    extraido = ", ".join(map(str, r.get("extracted-results") or []))
    referencias = info.get("reference") or []
    hallazgo = Hallazgo(
        f"nuclei:{plantilla}", limpiar(info.get("name", plantilla), 140), severidad, "probable", activo,
        url=lugar if lugar.startswith("http") else "", parametro=str(r.get("matcher-name") or ""), descripcion=limpiar(info.get("description", ""), 600),
        evidencia=limpiar(f"plantilla {plantilla}" + (f"; {extraido}" if extraido else ""), 400), reproducir=limpiar(r.get("curl-command", ""), 1500) or para_pegar(["nuclei", "-id", plantilla, "-u", lugar]),
        remedio=limpiar(info.get("remediation", ""), 400), referencias=[str(x) for x in ([referencias] if isinstance(referencias, str) else referencias)][:6], origen="nuclei")
    # Si la portada redirige, una misma plantilla lee el mismo dato en las dos páginas.
    if severidad == "info" and extraido and any((h.tipo, h.activo, h.evidencia) == (hallazgo.tipo, activo, hallazgo.evidencia) for h in ctx.estado.hallazgos.values()):
        return False
    ctx.hallazgo(hallazgo)
    return True
