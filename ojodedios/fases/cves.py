"""CVE conocidos de las versiones detectadas.

A las bases de datos solo se les envía producto y versión, nunca el objetivo.
"""

from __future__ import annotations

import json
import operator
import re
from collections import defaultdict
from collections.abc import Callable, Iterable
from urllib.parse import urlencode

from ..firmas.tecnologias import VERSION_EN
from ..fuentes import Descargador, ErrorFuente
from ..modelo import TODO, Hallazgo, cuenta, limpiar, orden_curl
from ..motor import Contexto

PAUSA_NVD = 6.5  # sin clave, NVD admite 5 consultas cada 30 segundos
MAXIMO_NVD = 40

CPE = {
    "Apache": "apache:http_server", "nginx": "f5:nginx", "OpenResty": "openresty:openresty", "Apache Tomcat": "apache:tomcat", "PHP": "php:php",
    "OpenSSL": "openssl:openssl", "Microsoft IIS": "microsoft:internet_information_services", "WordPress": "wordpress:wordpress", "Drupal": "drupal:drupal",
    "Jenkins": "jenkins:jenkins", "Gitea": "gitea:gitea", "Grafana": "grafana:grafana", "Kibana": "elastic:kibana", "Jira": "atlassian:jira_server",
    "Confluence": "atlassian:confluence_data_center", "phpMyAdmin": "phpmyadmin:phpmyadmin", "Jetty": "eclipse:jetty", "Phusion Passenger": "phusion:passenger",
    "marimo": "coreweave:marimo", "Joomla": "joomla:joomla\\!", "TYPO3": "typo3:typo3", "Moodle": "moodle:moodle", "Magento": "magento:magento",
    "PrestaShop": "prestashop:prestashop", "Roundcube": "roundcube:webmail", "SonarQube": "sonarsource:sonarqube", "GitLab": "gitlab:gitlab",
    "Keycloak": "redhat:keycloak", "Liferay": "liferay:liferay_portal", "Traefik": "traefik:traefik", "Caddy": "caddyserver:caddy", "Python": "python:python",
    "Webmin": "webmin:webmin", "Zabbix": "zabbix:zabbix", "Cacti": "cacti:cacti", "Gogs": "gogs:gogs", "Adminer": "adminer:adminer", "Openfire": "igniterealtime:openfire",
    "Metabase": "metabase:metabase", "Apache Airflow": "apache:airflow", "Apache Solr": "apache:solr", "Flowise": "flowiseai:flowise", "n8n": "n8n:n8n",
    "Langflow": "langflow:langflow", "Nexus": "sonatype:nexus", "Portainer": "portainer:portainer", "Nextcloud": "nextcloud:nextcloud_server", "Strapi": "strapi:strapi",
    "ownCloud": "owncloud:owncloud", "Mattermost": "mattermost:mattermost_server", "PRTG": "paessler:prtg_network_monitor", "HttpFileServer": "rejetto:http_file_server",
    "CUPS": "openprinting:cups", "Splunk": "splunk:splunk", "Umami": "umami:umami", "GLPI": "glpi-project:glpi",
    # nombres que da nmap
    "Apache httpd": "apache:http_server", "OpenSSH": "openbsd:openssh", "vsftpd": "vsftpd_project:vsftpd", "ProFTPD": "proftpd:proftpd",
    "Exim smtpd": "exim:exim", "MySQL": "oracle:mysql", "MariaDB": "mariadb:mariadb", "Samba smbd": "samba:samba", "Dovecot imapd": "dovecot:dovecot",
    "ISC BIND": "isc:bind", "Redis key-value store": "redis:redis",
}
PAQUETES = {
    "jQuery": ("npm", "jquery"), "jQuery UI": ("npm", "jquery-ui"), "Bootstrap": ("npm", "bootstrap"), "AngularJS": ("npm", "angular"), "Vue.js": ("npm", "vue"),
    "Lodash": ("npm", "lodash"), "Moment.js": ("npm", "moment"), "Handlebars": ("npm", "handlebars"), "DOMPurify": ("npm", "dompurify"), "Next.js": ("npm", "next"),
    "Ghost": ("npm", "ghost"), "gunicorn": ("PyPI", "gunicorn"), "Werkzeug": ("PyPI", "werkzeug"), "Angular": ("npm", "@angular/core"), "Nuxt": ("npm", "nuxt"),
    "marimo": ("PyPI", "marimo"), "Jupyter": ("PyPI", "jupyter-server"), "Gradio": ("PyPI", "gradio"), "MLflow": ("PyPI", "mlflow"), "Langflow": ("PyPI", "langflow"),
    "Flowise": ("npm", "flowise"), "n8n": ("npm", "n8n"), "Apache Airflow": ("PyPI", "apache-airflow"), "Umami": ("npm", "@umami/umami"),
}
# Se instalan como las publica su autor: aquí el número de versión sí dice qué fallos hay.
APLICACIONES = {"WordPress", "Drupal", "Jenkins", "Gitea", "Grafana", "Kibana", "Jira", "Confluence", "marimo", "Joomla", "TYPO3", "Moodle", "Magento", "PrestaShop",
                "Roundcube", "SonarQube", "GitLab", "Keycloak", "Liferay", "Webmin", "Zabbix", "Cacti", "Gogs", "Adminer", "Openfire", "Metabase", "Apache Airflow",
                "Apache Solr", "Flowise", "n8n", "Langflow", "Nexus", "Portainer", "Nextcloud", "ownCloud", "Strapi", "Mattermost", "PRTG", "HttpFileServer", "Splunk",
                "Umami", "GLPI", "Gradio", "MLflow", "Jupyter", "Ghost"}
# En los demás, «2.4» no dice qué versión es.
DE_DOS_CIFRAS = {"OpenSSH", "Microsoft IIS", "WordPress", "Exim smtpd", "Jenkins", "Webmin", "HttpFileServer"}
# Cómo se delata el paquete de una distribución: corrigen los fallos sin cambiar el número, que entonces dice poco.
DISTRIBUCIONES = {"Ubuntu": "ubuntu", "Debian": r"debian|\+deb\d+u\d", "Red Hat": "red ?hat", "CentOS": "centos", "Rocky Linux": "rocky", "AlmaLinux": "almalinux",
                  "Fedora": "fedora", "Amazon Linux": "amazon", "SUSE": "suse", "FreeBSD": "freebsd"}
DEL_SERVIDOR = {"Apache", "nginx", "OpenSSL"}  # la distribución que anuncia la cabecera Server solo vale para estos
_VERSION = re.compile(r"\d{1,9}(?:\.\d{1,9}){1,5}(?:[a-z]{1,2}(?![a-z0-9]))?")  # la letra final es de OpenSSL: 1.1.1k
_LIMITES = {"versionStartIncluding": operator.ge, "versionStartExcluding": operator.gt, "versionEndIncluding": operator.le, "versionEndExcluding": operator.lt}
EPSS_ALTO = 0.5  # de cada dos como este, uno se ataca en el mes siguiente
RESUMEN = 400
_GRAVEDAD_OSV = {"CRITICAL": 9.5, "HIGH": 8.0, "MODERATE": 5.5, "LOW": 3.0}


def ejecutar(ctx: Contexto) -> str:
    usos, nombres = _versiones(ctx)
    en_nvd = [c for c in usos if c[0] in nombres]
    if len(en_nvd) > MAXIMO_NVD:
        ctx.nota(f"Solo se buscaron CVE de {MAXIMO_NVD} de las {len(en_nvd)} versiones de servidor detectadas.")
        del en_nvd[MAXIMO_NVD:]
    elegidas = [c for c in usos if c[0] in PAQUETES or c in en_nvd]
    bajar = Descargador(cancelado=ctx.cancelado)
    ctx.estado.cves = []
    for i, (producto, version) in enumerate(elegidas):
        ctx.consola.avance(f"buscando CVE de {producto} {version}", i, len(elegidas))
        cves: dict[str, dict] = {}
        if producto in PAQUETES:
            cves |= _preguntar(ctx, "OSV", producto, version, lambda: _osv(bajar, *PAQUETES[producto], version))
        if (producto, version) in en_nvd:  # va después porque afina la nota y sabe cuáles se explotan
            ctx.cancelado.wait(PAUSA_NVD if (producto, version) != en_nvd[0] else 0)
            cves |= _preguntar(ctx, "NVD", producto, version, lambda: _nvd(bajar, nombres[producto], version))
        if cves:
            try:
                _anotar_epss(ctx, bajar, cves)
            finally:  # aunque se corte aquí, los CVE ya se saben
                _apuntar(ctx, producto, version, sorted(cves.values(), key=_riesgo), usos[producto, version])
    return f"{cuenta(len(elegidas), 'versión consultada', 'versiones consultadas')}, {len(ctx.estado.cves)} con CVE conocidos"


def _apuntar(ctx: Contexto, producto: str, version: str, lista: list[dict], lugares: dict[str, str]) -> None:
    ctx.estado.cves.append({"producto": producto, "version": version, "paquete": _distribucion(lugares.values()), "lugares": list(lugares), "lista": lista})
    for activo, vistos in {l: {l: a} for l, a in lugares.items()}.items() if producto in APLICACIONES else ((TODO, lugares),):
        ctx.hallazgo(_describir(producto, version, lista, activo, vistos))


def _riesgo(c: dict) -> tuple:
    """Primero lo que ya se usa para atacar; después, lo que cualquiera podría usar; al final, lo que solo es grave sobre el papel."""
    return not c["explotada"], (c["epss"] or 0) < EPSS_ALTO, not c["exploit"], -c["nota"], c["id"]


def _anotar_epss(ctx: Contexto, bajar: Callable[..., str], cves: dict[str, dict]) -> None:
    """La probabilidad de que cada uno se use en un ataque durante los próximos 30 días, según FIRST."""
    ids = sorted(c for c in cves if c.startswith("CVE-"))
    aviso = "EPSS no respondió: no se sabe qué probabilidad de ataque tiene cada CVE."
    if not ids or aviso in ctx.estado.notas:
        return
    try:
        for i in range(0, len(ids), 80):
            for fila in json.loads(bajar(f"https://api.first.org/data/v1/epss?{urlencode({'cve': ','.join(ids[i:i + 80])})}")).get("data", []):
                if fila["cve"] in cves:
                    cves[fila["cve"]]["epss"] = float(fila["epss"])
    except (ErrorFuente, ValueError, KeyError, TypeError, AttributeError):
        ctx.nota(aviso)


def _preguntar(ctx: Contexto, base: str, producto: str, version: str, buscar: Callable[[], list[dict]]) -> dict[str, dict]:
    try:
        return {c["id"]: c for c in buscar()}
    except (ErrorFuente, ValueError, KeyError, TypeError) as e:
        ctx.nota(f"{base} no respondió sobre {producto} {version}: {limpiar(str(e), 80)}.")
        return {}


def _versiones(ctx: Contexto) -> tuple[dict[tuple[str, str], dict[str, str]], dict[str, str]]:
    """(producto, versión) → dónde se ha visto y cómo se anuncia allí. Y el nombre oficial de cada producto."""
    usos: dict[tuple[str, str], dict[str, str]] = defaultdict(dict)
    nombres = dict(CPE)

    def anotar(producto: str, version: str, donde: str, anuncio: str, oficial: str = "") -> None:
        if "MariaDB" in version:
            producto, version = "MariaDB", version.removeprefix("5.5.5-")  # se hace pasar por MySQL 5.5.5
        numero = _VERSION.match(version)
        completa = numero and (producto in PAQUETES or producto in DE_DOS_CIFRAS or oficial and producto not in CPE or numero.group(0).count(".") > 1)
        if completa and producto and (producto in CPE or producto in PAQUETES or oficial):
            if oficial:
                nombres.setdefault(producto, oficial)
            usos[producto, numero.group(0)].setdefault(donde, anuncio)

    en_la_web: dict[tuple, set[str]] = defaultdict(set)
    for base, w in ctx.estado.webs.items():
        en_la_web[w.get("ip"), str(w.get("puerto"))] |= {x for t, v in w["tecnologias"].items() if v for x in (t, _programa(CPE.get(t, "")))}
        for tecnologia, version in w["tecnologias"].items():
            anotar(tecnologia, version, base, w.get("servidor", "") if tecnologia in DEL_SERVIDOR else version)
    for ip, datos in ctx.estado.ips.items():
        for puerto, servicio in datos["puertos"].items():
            if not {servicio["producto"], _programa(servicio.get("cpe", ""))} & en_la_web[ip, puerto]:  # nmap reconoce mil más que la fase web
                anotar(servicio["producto"], servicio["version"], f"{ip}:{puerto}", servicio["version"], servicio.get("cpe", ""))
    return usos, nombres


def _programa(cpe: str) -> str:
    """El producto sin el fabricante, que cambia de una base a otra: nmap aún da nginx a Igor Sysoev, y NVD, a F5."""
    return cpe.partition(":")[2]


def _orden(version: str) -> list[tuple]:
    """Clave para comparar versiones: 2.4.9 < 2.4.10, 1.1.1 < 1.1.1k y 3.0 = 3.0.0."""
    partes = [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in re.findall(r"\d+|[a-z]+", version.lower())]
    while partes and partes[-1] == (0, 0, ""):
        partes.pop()
    return partes


def afecta(criterio: dict, version: str) -> bool:
    """Si un criterio de NVD señala esa versión en concreto. Los que dicen «todas» o ninguna no cuentan."""
    escrita, esta = criterio["criteria"].split(":")[5], _orden(version)
    if escrita not in ("*", "-"):
        return criterio["vulnerable"] and _orden(escrita) == esta
    limites = [(compara, _orden(criterio[clave])) for clave, compara in _LIMITES.items() if clave in criterio]
    return criterio["vulnerable"] and bool(limites) and all(compara(esta, limite) for compara, limite in limites)


def _nvd(bajar, cpe: str, version: str) -> list[dict]:
    """NVD devuelve también fallos de módulos ajenos que funcionan sobre el producto: hay que mirar cada criterio."""
    consulta = urlencode({"cpeName": f"cpe:2.3:a:{cpe}:{version}:*:*:*:*:*:*:*"})
    cves = []
    for entrada in json.loads(bajar(f"https://services.nvd.nist.gov/rest/json/cves/2.0?{consulta}"))["vulnerabilities"]:
        c = entrada["cve"]
        criterios = [m for grupo in c.get("configurations", []) for nodo in grupo["nodes"] for m in nodo["cpeMatch"] if m["criteria"].startswith(f"cpe:2.3:a:{cpe}:")]
        if c.get("vulnStatus") == "Rejected" or not any(afecta(m, version) for m in criterios):
            continue
        metricas = c.get("metrics", {})
        nota = next((m[0]["cvssData"]["baseScore"] for clave in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2") if (m := metricas.get(clave))), 0)
        cves.append({"id": c["id"], "nota": float(nota), "explotada": bool(c.get("cisaExploitAdd")),
                     "exploit": any("Exploit" in (r.get("tags") or []) for r in c.get("references", [])), "epss": None,
                     "resumen": limpiar(next((d["value"] for idioma in ("es", "en") for d in c["descriptions"] if d["lang"] == idioma), ""), RESUMEN)})
    return cves


def _osv(bajar, ecosistema: str, paquete: str, version: str) -> list[dict]:
    consulta = json.dumps({"version": version, "package": {"name": paquete, "ecosystem": ecosistema}}).encode()
    cves: dict[str, dict] = {}  # un mismo CVE puede tener varias fichas y no todas dicen su gravedad
    for v in json.loads(bajar("https://api.osv.dev/v1/query", consulta)).get("vulns", []):
        identificador = next((a for a in v.get("aliases", []) if a.startswith("CVE-")), v["id"])
        nota = _GRAVEDAD_OSV.get((v.get("database_specific") or {}).get("severity", ""), 0.0)
        if identificador not in cves or nota > cves[identificador]["nota"]:
            cves[identificador] = {"id": identificador, "nota": nota, "explotada": False, "exploit": False, "epss": None,
                                   "resumen": limpiar(v.get("summary") or v.get("details") or "", RESUMEN)}
    return list(cves.values())


def _ficha(identificador: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{identificador}" if identificador.startswith("CVE-") else f"https://osv.dev/vulnerability/{identificador}"


def _distribucion(anuncios: Iterable[str]) -> str:
    """De quién es el paquete, o vacío si en algún sitio no consta que lo sea."""
    nombres = [next((n for n, patron in DISTRIBUCIONES.items() if re.search(patron, a, re.I)), "") for a in anuncios]
    return "" if "" in nombres else " y ".join(dict.fromkeys(nombres))


def _ver_version(producto: str, lugar: str) -> str:
    if lugar.startswith("http"):
        return orden_curl(lugar + (VERSION_EN[producto][0] if producto in VERSION_EN else ""))
    ip, _, puerto = lugar.rpartition(":")
    return f"nmap{' -6' if ':' in ip else ''} -sV -p {puerto} {ip}"


def _valorar(producto: str, cves: list[dict], paquete: str) -> tuple[str, str, str]:
    """Severidad, confianza y advertencia, según cuánto diga de verdad ese número de versión."""
    grave = any(c["explotada"] or c["nota"] >= 9 or (c["epss"] or 0) >= EPSS_ALTO for c in cves)
    if paquete:
        return ("baja" if grave else "info"), "revisar", (
            f"Se deduce del número de versión, y este es el paquete de {paquete}, que corrige los fallos sin cambiarlo: lo normal es que casi todos "
            "estén ya corregidos. Busca en sus avisos de seguridad si la revisión instalada los incluye.")
    if producto in APLICACIONES:
        critico = any((c["explotada"] or c["exploit"] or (c["epss"] or 0) >= EPSS_ALTO) and c["nota"] >= 9 for c in cves)
        return ("alta" if critico else "media" if grave else "baja"), ("probable" if critico else "revisar"), (
            "Se deduce de la versión que dice tener la propia aplicación. Mira en la ficha de cada CVE si exige alguna condición más.")
    return ("media" if grave else "baja"), "revisar", (
        "Se deduce del número de versión, y las distribuciones corrigen los fallos sin cambiarlo: hay que comprobar cada CVE antes de reportar.")


def _peligro(c: dict) -> str:
    """Lo que hace urgente a un CVE, además de su nota. Vacío si no consta nada."""
    if c["explotada"]:
        return ", explotada en ataques reales"
    probable = f", {c['epss']:.0%} de probabilidad de ataque en 30 días".replace("%", " %") if (c["epss"] or 0) >= 0.1 else ""
    return (", con exploit publicado" if c["exploit"] else "") + probable


def _describir(producto: str, version: str, cves: list[dict], activo: str, usos: dict[str, str]) -> Hallazgo:
    donde, paquete = list(usos), _distribucion(usos.values())
    severidad, confianza, advertencia = _valorar(producto, cves, paquete)
    explotadas = sum(c["explotada"] for c in cves)
    titulo = f"{producto} {version}{f', paquete de {paquete}' if paquete else ''}: {cuenta(len(cves), 'CVE conocido', 'CVE conocidos')}"
    lista = "; ".join(f"{c['id']} ({c['nota']:g}{_peligro(c)}): {limpiar(c['resumen'], 90)}" for c in cves[:6])
    resto = f" … y {len(cves) - 6} más" if len(cves) > 6 else ""
    lugares = f"{', '.join(donde[:5])}{f' y {len(donde) - 5} sitios más' if len(donde) > 5 else ''}{f' como «{usos[donde[0]]}»' if paquete else ''}"
    return Hallazgo(
        "version-vulnerable", titulo + (f", {explotadas} con explotación real" if explotadas else ""), severidad, confianza, activo,
        url=donde[0] if donde[0].startswith("http") else "", parametro=f"{producto} {version}", descripcion=advertencia,
        evidencia=f"{lista}{resto}; visto en {lugares}", reproducir=_ver_version(producto, donde[0]),
        remedio="Actualiza a una versión con soporte.", referencias=[_ficha(c["id"]) for c in cves[:6]])
