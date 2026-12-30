"""Qué hosts merecen atención primero y por qué."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .alcance import dominio_registrable, es_ip, normalizar_host
from .modelo import SEVERIDADES, TODO, Estado, Hallazgo

PESO = {"critica": 100, "alta": 40, "media": 15, "baja": 4, "info": 0}
CERTEZA = {"confirmada": 1.0, "probable": 0.8, "revisar": 0.5}
MAXIMO_INDICIOS = 25  # por debajo de un fallo alto probable: un indicio no lo adelanta

_PRUEBAS = {"dev", "devel", "desarrollo", "stg", "stage", "staging", "test", "tests", "testing", "prueba", "pruebas", "qa", "uat", "pre", "preprod", "beta",
            "alpha", "demo", "old", "legacy", "viejo", "backup", "bak", "sandbox", "poc", "lab", "tmp", "temp"}
_INTERNOS = {"admin", "intranet", "interno", "interna", "internal", "int", "corp", "vpn", "git", "ci", "db", "sql", "ldap", "sso", "backoffice", "panel",
             "erp", "crm", "monitor", "logs"}
_GESTION = {"Jenkins", "GitLab", "Gitea", "Grafana", "Kibana", "Elasticsearch", "Jira", "Confluence", "phpMyAdmin", "SonarQube", "Apache Tomcat", "Keycloak",
            "Roundcube", "Zimbra", "cPanel", "Liferay", "Swagger UI", "Jupyter", "marimo"}
_PROMETEDORES = ("rce", "ssrf", "lfi", "ssti", "sqli", "idor", "redireccion")


@dataclass
class Activo:
    host: str
    puntos: float = 0
    severidad: str = ""  # la del peor fallo, o vacío si no tiene ninguno
    fallos: list[str] = field(default_factory=list)
    senales: list[str] = field(default_factory=list)
    sitios: list[str] = field(default_factory=list)


def host_de(activo: str) -> str | None:
    """El host de una URL, de «host:puerto» o de un nombre suelto."""
    if "://" in activo:
        activo = urlsplit(activo).hostname or ""
    elif activo.count(":") == 1:
        activo = activo.partition(":")[0]
    return normalizar_host(activo) if "." in activo or ":" in activo else None


def ordenar(estado: Estado) -> list[Activo]:
    """Todos los hosts con algún sitio o fallo, del que más promete al que menos.

    Si todavía no se ha visitado ningún sitio, entran los nombres: algo dicen por sí solos.
    """
    activos: dict[str, Activo] = {}
    fallos: dict[str, list[Hallazgo]] = defaultdict(list)
    for h in estado.ordenados():
        if host := host_de(h.activo):
            fallos[host].append(h)
    for base, w in estado.webs.items():
        activos.setdefault(w["host"], Activo(w["host"])).sitios.append(base)
    nombres = [] if "web" in estado.fases else [n for n, d in estado.subdominios.items() if d["ips"] or not estado.hecha("dns")]
    for host in [*fallos, *nombres]:
        activos.setdefault(host, Activo(host))

    senales = _Senales(estado)
    for host, a in activos.items():
        pesos = sorted((PESO[h.severidad] * CERTEZA[h.confianza] for h in fallos[host]), reverse=True)
        a.puntos = sum(p / n for n, p in enumerate(pesos, 1))  # el décimo fallo leve no aporta tanto como el primero
        a.fallos = list(dict.fromkeys(h.titulo for h in fallos[host] if h.severidad != "info"))
        a.severidad = min((h.severidad for h in fallos[host]), key=SEVERIDADES.index, default="")
        if not a.sitios or any(not estado.webs[s].get("clon_de") for s in a.sitios):
            indicios = list(senales.de(a))
            a.puntos += min(MAXIMO_INDICIOS, sum(puntos for puntos, _ in indicios))
            a.senales = [motivo for _, motivo in indicios]
    return sorted(activos.values(), key=lambda a: (-a.puntos, a.host))


class _Senales:
    """Indicios que no son un fallo pero dicen dónde es más probable encontrarlo."""

    def __init__(self, estado: Estado):
        self.webs = estado.webs
        # Los que ya señalan a un sitio concreto cuentan como fallo suyo.
        self.vulnerables = {h.parametro: h.severidad for h in estado.hallazgos.values() if h.tipo == "version-vulnerable" and h.activo == TODO}
        self.formularios, self.clases, self.rutas = defaultdict(list), defaultdict(Counter), Counter()
        for f in estado.formularios:
            self.formularios[urlsplit(f["accion"]).hostname].append(f)
        for p in estado.parametros.values():
            self.clases[urlsplit(p["url"]).hostname].update(p["clases"])
        for r in estado.rutas:
            self.rutas[urlsplit(r["url"]).hostname] += 1

    def de(self, a: Activo) -> Iterator[tuple[float, str]]:
        webs = [self.webs[s] for s in a.sitios]
        if any(w.get("nuevo") for w in webs):
            yield 15, "nuevo desde el escaneo anterior"
        etiquetas = set() if es_ip(a.host) else set(re.split(r"[.\-_\d]+", a.host.removesuffix(dominio_registrable(a.host))))
        if etiquetas & _PRUEBAS:
            yield 12, "su nombre sugiere un entorno de pruebas"
        elif etiquetas & _INTERNOS:
            yield 10, "su nombre sugiere uso interno"
        tecnologias = {t: v for w in webs for t, v in w["tecnologias"].items()}
        for t in sorted(_GESTION & set(tecnologias)):
            yield 10, f"usa {t}"
        for t, v in sorted(tecnologias.items()):
            if v and (severidad := self.vulnerables.get(f"{t} {v}")):
                yield 8 if severidad == "media" else 3, f"{t} {v} con CVE conocidos"
        if any(f["fichero"] for f in self.formularios[a.host]):
            yield 12, "sube ficheros"
        if any(f["clave"] for f in self.formularios[a.host]):
            yield 6, "tiene pantalla de acceso"
        clases = [c for c in _PROMETEDORES if self.clases[a.host][c]]
        if clases:
            yield min(15, 3 * len(clases)), f"parámetros que probar ({', '.join(clases)})"
        if n := self.rutas[a.host]:
            yield min(10, 2 * n), f"{n} ruta{'s' if n > 1 else ''} sin enlazar"
        if webs and not any(w["cdn"] or w["cortafuegos"] for w in webs):
            yield 5, "sin cortafuegos ni CDN delante"
        if raros := sorted({w["puerto"] for w in webs} - {80, 443}):
            yield 4, f"puertos poco habituales ({', '.join(map(str, raros))})"
        if vetados := sorted({w["estado"] for w in webs if w["estado"] in (401, 403)}):
            yield 3, f"acceso restringido ({vetados[0]})"
