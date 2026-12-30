"""Ficheros y consolas que no deberían ser públicos, y cómo reconocerlos sin fiarse de un «200»."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Exposicion:
    tipo: str
    titulo: str
    severidad: str
    rutas: tuple[str, ...]
    patron: re.Pattern
    html: bool = False           # la firma aparece en una página; si no, un HTML nunca vale
    puertos: tuple[int, ...] = ()  # solo tiene sentido en estos puertos


def _e(tipo, titulo, severidad, rutas, patron, **extra) -> Exposicion:
    return Exposicion(tipo, titulo, severidad, tuple(rutas.split()), re.compile(patron.encode("latin-1")), **extra)


EXPOSICIONES = (
    # repositorios y configuración
    _e("git-expuesto", "Repositorio .git descargable", "alta", "/.git/HEAD /.git/config", r"\A(?:ref: refs/|[0-9a-f]{40}\s*\Z|\[core\])"),
    _e("repositorio-expuesto", "Repositorio de código descargable", "alta", "/.svn/wc.db /.svn/entries /.hg/requires", r"\A(?:SQLite format 3|\d+\s*\n\s*\n?dir|(?:revlogv1|dotencode|fncache|store)\n)"),
    _e("env-expuesto", "Fichero .env público", "critica",
       "/.env /.env.local /.env.production /.env.prod /.env.dev /.env.development /.env.staging /.env.backup /.env.bak /.env.old /.env.save /api/.env /app/.env /config/.env /backend/.env",
       r"\A(?>\s*#.*\n)*+\s*+(?:export[ \t]+)?[A-Za-z][A-Za-z0-9_]{2,}[ \t]*=.*+(?:\n(?:.*\n)*?[ \t]*(?:export[ \t]+)?[A-Za-z][A-Za-z0-9_]{2,}[ \t]*=|\s*+\Z)"),
    _e("credenciales-expuestas", "Fichero con credenciales público", "critica", "/.aws/credentials", r"aws_access_key_id\s*="),
    _e("credenciales-expuestas", "Fichero con credenciales público", "critica", "/.git-credentials", r"\Ahttps?://[^\s:]+:[^\s@]+@"),
    _e("credenciales-expuestas", "Clave privada pública", "critica", "/id_rsa /.ssh/id_rsa /.ssh/id_ed25519 /server.key /privatekey.key /ssl/private.key", r"\A\s*-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
    _e("credenciales-expuestas", "Fichero con credenciales público", "alta", "/.npmrc", r"_authToken\s*="),
    _e("credenciales-expuestas", "Fichero con credenciales público", "alta", "/.docker/config.json /.dockercfg", r"\"auths?\"\s*:"),
    _e("credenciales-expuestas", "Fichero con credenciales público", "alta", "/.htpasswd", r"(?m)\A[\w.@-]+:(?:\$apr1\$|\$2[aby]\$|\{SHA\}|\$5\$|\$6\$)"),
    _e("credenciales-expuestas", "Fichero con credenciales público", "alta", "/sftp-config.json /.vscode/sftp.json /sftp.json", r"\"(?:password|host)\"\s*:[\s\S]*\"(?:password|user(?:name)?|remote_?[pP]ath)\"\s*:"),
    _e("configuracion-expuesta", "Estado de Terraform público", "critica", "/terraform.tfstate /.terraform/terraform.tfstate", r"\"terraform_version\"\s*:"),
    _e("configuracion-expuesta", "Fichero de configuración público", "alta", "/appsettings.json /appsettings.Development.json /appsettings.Production.json", r"\"ConnectionStrings\"\s*:"),
    _e("configuracion-expuesta", "Fichero de configuración público", "alta", "/config/database.yml /database.yml", r"(?m)^[ \t]+(?:adapter|password)[ \t]*:"),
    _e("configuracion-expuesta", "Fichero de configuración público", "media", "/application.properties /application.yml /config/application.yml", r"(?m)^(?:spring[.:]|server[.:]|management\.)"),
    _e("configuracion-expuesta", "Fichero de configuración público", "media", "/docker-compose.yml /docker-compose.yaml /docker-compose.prod.yml", r"(?m)^services\s*:"),
    _e("configuracion-expuesta", "Fichero de configuración público", "media", "/web.config", r"<configuration[\s>]"),
    _e("configuracion-expuesta", "Definición de despliegue pública", "baja", "/.gitlab-ci.yml /Jenkinsfile /Dockerfile", r"(?m)^(?:stages|image|before_script|variables)\s*:|^[ \t]*pipeline\s*\{|\A(?:#.*\n|\s)*FROM\s+\S+"),
    _e("codigo-expuesto", "Código fuente descargable", "alta",
       "/wp-config.php.bak /wp-config.php~ /wp-config.php.old /wp-config.php.save /wp-config.txt /config.php.bak /config.php~ /configuration.php.bak /index.php.bak /index.php~ /settings.php.bak",
       r"<\?php"),
    _e("codigo-expuesto", "Código fuente descargable", "alta", "/settings.py /local_settings.py /config.py", r"(?m)^[ \t]*(?:SECRET_KEY|DATABASES|import os|from \w+ import)\b"),
    _e("ds-store", "Fichero .DS_Store público", "baja", "/.DS_Store", r"\A\x00\x00\x00\x01Bud1"),
    _e("registro-expuesto", "Fichero de registro público", "media", "/wp-content/debug.log /debug.log /error.log /error_log /logs/error.log /storage/logs/laravel.log /npm-debug.log",
       r"PHP (?:Notice|Warning|Fatal error|Deprecated|Parse error)|\[\d{4}-\d\d-\d\d[^\]]*\] \w+\.(?:ERROR|INFO|DEBUG|WARNING)|\[(?:error|warn|notice)\] |\A0 info it worked"),
    _e("historial-expuesto", "Historial de órdenes público", "alta", "/.bash_history /.zsh_history /.mysql_history", r"(?m)^(?:: \d+:\d+;)?(?:cd|ls|sudo|git|ssh|vi|vim|nano|cat|docker|mysql|SELECT|show databases)\b.*\n[\s\S]*^(?:: \d+:\d+;)?(?:cd|ls|sudo|git|ssh|vi|vim|nano|cat|docker|mysql|SELECT|exit)\b"),
    # diagnóstico
    _e("phpinfo", "phpinfo() público", "baja", "/phpinfo.php /info.php /php.php /test.php /pi.php /i.php /phpinfo", r"<h1[^>]*>PHP Version|<title>(?:PHP [\d.]+ - )?phpinfo\(\)", html=True),
    _e("server-status", "Estado interno del servidor público", "media", "/server-status /server-info", r"<h1>\s*Apache Server (?:Status|Information)", html=True),
    _e("estado-nginx", "Estado de nginx público", "info", "/nginx_status /status /basic_status", r"\AActive connections:\s*\d+"),
    _e("actuator", "Spring Boot Actuator revela la configuración", "alta", "/actuator/env /env /manage/env /management/env", r"\"(?:activeProfiles|propertySources)\"\s*:"),
    _e("volcado-de-memoria", "Volcado de memoria de Java descargable", "critica", "/actuator/heapdump /heapdump", r"\AJAVA PROFILE 1\.0"),
    _e("actuator-indice", "Spring Boot Actuator accesible", "baja", "/actuator /manage /management", r"\"_links\"\s*:\s*\{\s*\"self\""),
    _e("depurador-expuesto", "Herramienta de depuración pública", "media", "/_profiler /_profiler/latest /app_dev.php/_profiler", r"<title>Symfony Profiler|sf-toolbar|class=\"sf-profiler", html=True),
    _e("depurador-expuesto", "Herramienta de depuración pública", "media", "/telescope /telescope/requests", r"<title>[^<]*Telescope", html=True),
    _e("depurador-expuesto", "Herramienta de depuración pública", "media", "/debug/pprof/", r"Types of profiles available", html=True),
    _e("depurador-expuesto", "Registro de errores ASP.NET público", "media", "/elmah.axd /trace.axd", r"<title>\s*(?:Error log for|Trace\.axd|Application Trace)", html=True),
    _e("metricas", "Métricas internas públicas", "baja", "/metrics /actuator/prometheus", r"\A# (?:HELP|TYPE) \w+"),
    _e("graphiql", "Consola interactiva de GraphQL pública", "info", "/graphiql /playground /graphql/console /altair", r"<title>[^<]*(?:GraphiQL|GraphQL Playground|Altair)", html=True),
    # API
    _e("openapi", "Definición de la API pública", "info",
       "/swagger.json /openapi.json /v2/api-docs /v3/api-docs /api/swagger.json /api/openapi.json /swagger/v1/swagger.json /api-docs /api/v1/openapi.json /openapi.yaml /swagger.yaml",
       r"\A\s*\{[\s\S]{0,400}\"(?:swagger|openapi)\"\s*:\s*\"|(?m:\A(?:swagger|openapi)\s*:)"),
    _e("usuarios-wordpress", "WordPress enumera sus usuarios", "baja", "/wp-json/wp/v2/users /?rest_route=/wp/v2/users", r"\A\s*\[\s*\{\s*\"id\"\s*:\s*\d+[\s\S]*\"slug\"\s*:"),
    # servicios de infraestructura por HTTP
    _e("servicio-sin-autenticar", "Elasticsearch atiende sin autenticación", "alta", "/_cat/indices?v", r"\Ahealth\s+status\s+index"),
    _e("servicio-sin-autenticar", "CouchDB atiende sin autenticación", "alta", "/_all_dbs", r"\A\[\s*\"", puertos=(5984,)),
    _e("servicio-sin-autenticar", "API de Docker sin autenticación", "critica", "/version", r"\"ApiVersion\"\s*:[\s\S]*\"KernelVersion\"", puertos=(2375, 2376)),
    _e("servicio-sin-autenticar", "Kubelet atiende sin autenticación", "critica", "/pods", r"\"kind\"\s*:\s*\"PodList\"", puertos=(10250, 10255)),
    _e("servicio-sin-autenticar", "API de Kubernetes sin autenticación", "critica", "/api/v1/namespaces", r"\"kind\"\s*:\s*\"NamespaceList\"", puertos=(6443, 8001, 8080, 443)),
    _e("servicio-sin-autenticar", "etcd atiende sin autenticación", "critica", "/v2/keys/", r"\"action\"\s*:\s*\"get\"", puertos=(2379,)),
    _e("servicio-sin-autenticar", "Consul atiende sin autenticación", "alta", "/v1/agent/self", r"\"Config\"\s*:\s*\{[\s\S]{0,200}\"Datacenter\""),
    _e("servicio-sin-autenticar", "Registro de Docker sin autenticación", "alta", "/v2/_catalog", r"\A\s*\{\s*\"repositories\"\s*:"),
    _e("servicio-sin-autenticar", "Consola de scripts de Jenkins sin autenticación", "critica", "/script", r"<title>[^<]*Jenkins[\s\S]*(?:Script Console|Consola de scripts)", html=True),
    _e("panel-expuesto", "Panel de base de datos público", "baja", "/phpmyadmin/ /pma/ /phpMyAdmin/ /adminer.php /adminer/", r"<title>[^<]*(?:phpMyAdmin|Adminer)", html=True),
    _e("panel-expuesto", "Panel de administración público", "baja", "/druid/index.html /jolokia/version /solr/ /console /h2-console/", r"<title>(?:druid|Solr Admin|H2 Console|Oracle WebLogic)|\"agent\"\s*:\s*\"\d", html=True),
    _e("crossdomain", "crossdomain.xml permite cualquier origen", "info", "/crossdomain.xml", r"<allow-access-from\s+domain=\"\*\""),
)

LISTADO = re.compile(rb"<title>Index of /|<h1>Index of /|<title>Directory listing for /|\[To Parent Directory\]", re.I)
CARPETAS = ("/", "/uploads/", "/files/", "/backup/", "/backups/", "/images/", "/static/", "/assets/", "/logs/", "/tmp/", "/data/", "/wp-content/uploads/")

COPIAS = {".zip": rb"\APK\x03\x04", ".tar.gz": rb"\A\x1f\x8b\x08", ".tgz": rb"\A\x1f\x8b\x08", ".sql.gz": rb"\A\x1f\x8b\x08",
          ".rar": rb"\ARar!\x1a", ".7z": rb"\A7z\xbc\xaf\x27\x1c", ".sql": rb"(?i)\A(?:\s|--.*\n|/\*[\s\S]*?\*/;?)*(?:CREATE|INSERT|DROP|SET|USE|PRAGMA|BEGIN)\b|-- (?:MySQL|MariaDB|PostgreSQL)"}

INTERES = """admin administrator admin.php admin/login administracion panel dashboard login signin acceso user/login users/sign_in auth/login account register signup
api api/v1 api/v2 api/health api/users rest v1 graphql swagger swagger-ui.html swagger-ui/ api/docs docs redoc wp-login.php wp-admin/ xmlrpc.php administrator/ user manager/html
host-manager/html jenkins gitlab grafana kibana prometheus sonar nexus portainer phpmyadmin adminer webmail roundcube owa/ remote/login vpn citrix/
upload uploads upload.php files download backup backups old new test dev staging beta demo tmp temp logs private internal intranet config setup install install.php
console debug status health healthz info version server jmx-console web-console invoker/JMXInvokerServlet cgi-bin/ .well-known/security.txt .well-known/openid-configuration
crm erp shop store cart checkout payment portal support ticket monitor""".split()
