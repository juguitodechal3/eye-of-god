"""Reconoce tecnologías y versiones a partir de una respuesta HTTP."""

from __future__ import annotations

import re

from ..analisis.html import Pagina
from ..red import Respuesta

# (nombre, dónde mirar, patrón). El primer grupo, si existe, es la versión.
_V = r"v?(\d{1,14}(?:\.\d{1,14}){1,9}[a-z]?\d{0,14})"
_FIRMAS = [(nombre, donde, re.compile(patron, re.I)) for nombre, donde, patron in (
    # servidores
    ("nginx", "server", rf"^nginx(?:/{_V})?"),
    ("OpenResty", "server", rf"openresty(?:/{_V})?"),
    ("Apache", "server", rf"\bApache(?!-Coyote|\s?Tomcat)(?:/{_V})?"),
    ("Apache Tomcat", "server", rf"Tomcat(?:/{_V})?|Apache-Coyote"),
    ("Microsoft IIS", "server", rf"Microsoft-IIS(?:/{_V})?"),
    ("LiteSpeed", "server", r"LiteSpeed"),
    ("Caddy", "server", r"^Caddy"),
    ("Jetty", "server", rf"Jetty\(?{_V}?"),
    ("Kestrel", "server", r"^Kestrel"),
    ("gunicorn", "server", rf"gunicorn(?:/{_V})?"),
    ("Werkzeug", "server", rf"Werkzeug(?:/{_V})?"),
    ("uvicorn", "server", r"^uvicorn"),
    ("Python", "server", rf"\bPython/{_V}"),
    ("OpenSSL", "server", rf"\bOpenSSL/{_V}"),
    ("Envoy", "server", r"^envoy"),
    ("Traefik", "server", r"traefik"),
    # lenguajes y marcos
    ("PHP", "x-powered-by", rf"PHP(?:/{_V})?"),
    ("PHP", "server", rf"\bPHP/{_V}"),
    ("PHP", "set-cookie", r"^PHPSESSID="),
    ("ASP.NET", "x-powered-by", r"ASP\.NET"),
    ("ASP.NET", "x-aspnet-version", _V),
    ("ASP.NET", "set-cookie", r"^(?:ASP\.NET_SessionId|\.AspNetCore)"),
    ("ASP.NET MVC", "x-aspnetmvc-version", _V),
    ("Express", "x-powered-by", r"^Express"),
    ("Next.js", "x-powered-by", rf"Next\.js(?: {_V})?"),
    ("Next.js", "html", r"/_next/static/|id=\"__NEXT_DATA__\""),
    ("Nuxt", "html", r"/_nuxt/|window\.__NUXT__"),
    ("Java Servlet", "set-cookie", r"^JSESSIONID="),
    ("Spring Boot", "html", r"Whitelabel Error Page"),
    ("Laravel", "set-cookie", r"^(?:laravel_session|XSRF-TOKEN=eyJpdiI6)"),
    ("Symfony", "x-debug-token-link", r"."),
    ("Django", "set-cookie", r"^(?:csrftoken|django_language)="),
    ("Ruby on Rails", "set-cookie", r"^_[a-z0-9_]+_session=.+--[0-9a-f]{40}"),
    ("Phusion Passenger", "x-powered-by", rf"Phusion Passenger(?:\(R\))?(?: {_V})?"),
    ("CodeIgniter", "set-cookie", r"^ci_session="),
    # gestores de contenido y aplicaciones
    ("WordPress", "generator", rf"^WordPress(?: {_V})?"),
    ("WordPress", "html", r"/wp-(?:content|includes)/"),
    ("Drupal", "generator", r"^Drupal(?: (\d+(?:\.\d+)*))?"),
    ("Drupal", "x-generator", r"^Drupal(?: (\d+(?:\.\d+)*))?"),
    ("Joomla", "generator", r"^Joomla"),
    ("TYPO3", "generator", r"^TYPO3"),
    ("PrestaShop", "generator", r"^PrestaShop"),
    ("Magento", "html", r"Magento_|/static/version\d+/frontend/"),
    ("Magento", "set-cookie", r"^X-Magento-Vary="),
    ("Shopify", "html", r"cdn\.shopify\.com/s/files"),
    ("Moodle", "set-cookie", r"^MoodleSession"),
    ("Ghost", "generator", rf"^Ghost(?: {_V})?"),
    ("Hugo", "generator", rf"^Hugo(?: {_V})?"),
    ("Liferay", "liferay-portal", r"."),
    ("Jenkins", "x-jenkins", _V),
    ("GitLab", "html", r"content=\"GitLab\"|gon\.gitlab_url"),
    ("Gitea", "html", rf"content=\"Gitea|Powered by Gitea(?:\s+Version:\s*{_V})?"),
    ("Grafana", "html", rf"grafanaBootData(?:.{{0,4000}}?\"version\":\"{_V}\")?"),
    ("Kibana", "kbn-name", r"."),
    ("Kibana", "kbn-version", _V),
    ("Elasticsearch", "x-elastic-product", r"Elasticsearch"),
    ("Jira", "html", rf"name=\"application-name\" content=\"JIRA\"(?:.{{0,600}}?data-version=\"{_V}\")?"),
    ("Confluence", "html", rf"name=\"ajs-version-number\" content=\"{_V}\""),
    ("phpMyAdmin", "html", rf"phpMyAdmin(?:.{{0,300}}?PMA_VERSION:\"{_V}\")|pma_navigation|<title>phpMyAdmin"),
    ("SonarQube", "html", r"<title>SonarQube"),
    ("Keycloak", "html", r"/resources/[a-z0-9]+/(?:login|admin)/keycloak"),
    ("Roundcube", "html", r"rcmail\s*=\s*new rcube_webmail"),
    ("Zimbra", "html", r"<title>Zimbra"),
    ("Swagger UI", "html", r"swagger-ui(?:-bundle)?\.js"),
    ("Jupyter", "html", r"id=\"jupyter-config-data\"|<title>(?:JupyterLab|JupyterHub|Jupyter (?:Notebook|Server))</title>"),
    ("marimo", "html", rf"<marimo-version data-version=\"{_V}\"|<title>marimo</title>"),
    ("cPanel", "server", r"^cpsrvd"),
    ("Webmin", "server", rf"^MiniServ(?:/{_V})?"),
    ("PRTG", "server", rf"^PRTG(?:/{_V})?"),
    ("HttpFileServer", "server", rf"^HFS {_V}"),
    ("Nexus", "server", rf"^Nexus(?:/{_V})?"),
    ("CUPS", "server", rf"^CUPS(?:/{_V})?"),
    ("MinIO", "server", r"^MinIO"),
    ("Splunk", "server", r"^Splunkd"),
    ("GlassFish", "server", rf"GlassFish Server.{{0,40}}?{_V}"),
    ("Mattermost", "x-version-id", r"^(\d+\.\d+\.\d+)\."),
    ("ClickHouse", "x-clickhouse-server-display-name", r"."),
    ("ClickHouse", "html", r"<title>ClickHouse"),
    ("Apache Tomcat", "html", rf"<title>Apache Tomcat(?:/{_V})?[^<]*</title>|<h3>Apache Tomcat/{_V}"),
    ("Zabbix", "html", r"jsLoader\.php\?ver=(\d+\.\d+\.\d+)|<title>[^<]{0,60}Zabbix</title>"),
    ("Cacti", "html", rf"<title>Login to Cacti</title>(?:.{{0,6000}}?Version {_V})?"),
    ("Adminer", "html", rf"<title>[^<]{{0,60}}Adminer</title>(?:.{{0,6000}}?class=[\"']version[\"']>\s*{_V})?"),
    ("Openfire", "html", rf"Openfire, [^<:]{{1,20}}: {_V}"),
    ("Gradio", "html", rf"window\.gradio_config\s*=\s*\{{(?:.{{0,2000}}?\"version\":\s*\"{_V}\")?"),
    ("Flowise", "html", r"<title>Flowise - "),
    ("n8n", "html", r"<title>n8n\.io"),
    ("Langflow", "html", r"<title>Langflow</title>"),
    ("Metabase", "html", rf"window\.Metabase(?:Bootstrap|Root)(?:.{{0,60000}}?\"tag\":\s*\"{_V}\")?"),
    ("RabbitMQ", "html", r"<title>RabbitMQ Management"),
    ("Apache Airflow", "html", r"<title>[^<]{0,40}Airflow</title>"),
    ("Apache Solr", "html", rf"<title>Solr Admin</title>(?:.{{0,2000}}?\.ico\?_={_V})?"),
    ("Apache ActiveMQ", "html", r"<title>Apache ActiveMQ"),
    ("GLPI", "html", r"<title>[^<]{0,60}GLPI(?: - [^<]{0,60})?</title>"),
    ("Gogs", "html", rf"content=\"Gogs(?:.{{0,40000}}?Gogs Version: {_V}|.{{0,40000}}?Version: {_V} Page:)?"),
    ("Strapi", "x-powered-by", r"^Strapi"),
    ("Portainer", "html", r"<title>Portainer|ng-app=\"portainer"),
    ("Umami", "html", r"<title>(?:Login \| umami|umami - login)"),
    ("MLflow", "html", r"<title>MLflow</title>"),
    ("Nextcloud", "html", r"<title>\s*(?:[^<]{0,40} [–-] )?Nextcloud\s*</title>|data-requesttoken=.{0,4000}?/core/img/.{0,4000}?nextcloud"),
    ("ownCloud", "html", r"<title>\s*ownCloud\s*</title>"),
    ("osTicket", "html", r"powered by osTicket|osTicket :: "),
    ("Superset", "html", r"<title>Superset</title>"),
    ("CMS Made Simple", "generator", r"^CMS Made Simple"),
    ("Backdrop CMS", "generator", r"^Backdrop CMS"),
    ("Chamilo", "generator", r"^Chamilo"),
    ("Grav", "generator", r"^GravCMS"),
    # bibliotecas del navegador
    ("jQuery", "script", rf"jquery[.@/-]{_V}(?:\.slim)?(?:\.min)?\.js|jquery[/@]{_V}/|ajax/libs/jquery/{_V}/"),
    ("jQuery UI", "script", rf"jquery-ui[.@/-]{_V}|jqueryui/{_V}/"),
    ("Bootstrap", "script", rf"bootstrap[.@/-]{_V}|bootstrap/{_V}/"),
    ("AngularJS", "script", rf"angular(?:js)?[.@/-]{_V}|angularjs/{_V}/"),
    ("Vue.js", "script", rf"vue[.@/-]{_V}|/vue/{_V}/"),
    ("Lodash", "script", rf"lodash(?:\.js)?[.@/-]{_V}"),
    ("Moment.js", "script", rf"moment(?:\.js)?[.@/-]{_V}"),
    ("Handlebars", "script", rf"handlebars(?:\.js)?[.@/-]{_V}"),
    ("DOMPurify", "script", rf"dompurify[.@/-]{_V}"),
    ("Angular", "html", rf"ng-version=\"{_V}"),
    # perímetro
    ("Cloudflare", "cf-ray", r"."),
    ("CloudFront", "x-amz-cf-id", r"."),
    ("Fastly", "x-served-by", r"^cache-"),
    ("Akamai", "server", r"AkamaiGHost|AkamaiNetStorage"),
    ("Imperva", "x-iinfo", r"."),
    ("Imperva", "set-cookie", r"^(?:incap_ses|visid_incap)"),
    ("Sucuri", "x-sucuri-id", r"."),
    ("Azure Front Door", "x-azure-ref", r"."),
    ("AWS WAF", "set-cookie", r"^aws-waf-token="),
    ("F5 BIG-IP", "set-cookie", r"^BIGipServer"),
    ("F5 BIG-IP", "server", r"^BigIP"),
    ("Amazon S3", "server", r"^AmazonS3"),
    ("AWS ELB", "server", r"^awselb"),
    ("Varnish", "via", r"varnish"),
)]

# Dónde le dicen su versión a cualquiera las aplicaciones que la callan en la portada.
VERSION_EN = {nombre: (ruta, re.compile(patron)) for nombre, ruta, patron in (
    ("Gitea", "/api/v1/version", rf"\"version\"\s*:\s*\"{_V}"),
    ("Grafana", "/api/health", rf"\"version\"\s*:\s*\"{_V}"),
    ("Jira", "/rest/api/2/serverInfo", rf"\"version\"\s*:\s*\"{_V}"),
    ("Jupyter", "/api", rf"\"version\"\s*:\s*\"{_V}"),
    ("Kibana", "/api/status", rf"\"number\"\s*:\s*\"{_V}"),
    ("SonarQube", "/api/server/version", rf"^\s*{_V}\s*$"),
    ("marimo", "/api/version", rf"^\s*{_V}\s*$"),
    ("Metabase", "/api/session/properties", rf"\"tag\"\s*:\s*\"{_V}"),
    ("n8n", "/rest/settings", rf"\"versionCli\"\s*:\s*\"{_V}"),
    ("Flowise", "/api/v1/version", rf"\"version\"\s*:\s*\"{_V}"),
    ("Langflow", "/api/v1/version", rf"\"version\"\s*:\s*\"{_V}"),
    ("Apache Airflow", "/api/v1/version", rf"\"version\"\s*:\s*\"{_V}"),
    ("Apache Solr", "/solr/admin/info/system?wt=json", rf"\"solr-spec-version\"\s*:\s*\"{_V}"),
    ("Portainer", "/api/status", rf"\"Version\"\s*:\s*\"{_V}"),
    ("MLflow", "/version", rf"^\s*{_V}\s*$"),
    ("Nextcloud", "/status.php", rf"\"versionstring\"\s*:\s*\"{_V}"),
    ("ownCloud", "/status.php", rf"\"versionstring\"\s*:\s*\"{_V}"),
    ("Strapi", "/admin/strapiVersion", rf"\"strapiVersion\"\s*:\s*\"{_V}"),
    ("Joomla", "/administrator/manifests/files/joomla.xml", rf"<version>{_V}</version>"),
    ("Drupal", "/core/CHANGELOG.txt", rf"Drupal {_V}"),
    ("Umami", "/~404", rf"\bv{_V}"),
)}

CORTAFUEGOS = {"Cloudflare", "Imperva", "Sucuri", "AWS WAF", "F5 BIG-IP", "Akamai"}
CDN = {"Cloudflare", "CloudFront", "Fastly", "Akamai", "Imperva", "Sucuri", "Azure Front Door"}


def detectar(r: Respuesta, pagina: Pagina) -> dict[str, str]:
    """Devuelve {tecnología: versión}, con versión vacía si no se conoce."""
    html = r.texto[:300_000] if r.es_html else ""
    encontradas: dict[str, str] = {}
    for nombre, donde, patron in _FIRMAS:
        if donde == "html":
            textos = [html] if html else []
        elif donde == "script":
            textos = pagina.scripts
        elif donde == "generator":
            textos = [pagina.generador] if pagina.generador else []
        else:
            textos = r.todas(donde)
        for texto in textos:
            if m := patron.search(texto):
                version = next((g for g in m.groups() if g), "")
                encontradas[nombre] = encontradas.get(nombre) or version
    return encontradas
