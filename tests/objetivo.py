"""Empresa ficticia con fallos plantados, sitios sanos y trampas para falsos positivos."""

import html
import io
import json
import re
import tempfile
import types
import zipfile
from unittest import mock
from urllib.parse import unquote

from ojodedios.alcance import Alcance
from ojodedios.consola import Consola
from ojodedios.fases import udp
from ojodedios.modelo import Estado
from ojodedios.motor import Contexto, Opciones
from tests.laboratorio import ServidorDNS, ServidorHTTP, carpeta_temporal, certificado

CLAVE_STRIPE = "sk_" + "live_" + "9fKq2LmX7vRt4WbY8nZc3PdH"
PASSWD = b"root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n"
TEXTO = ("Content-Type", "text/html; charset=utf-8")
SEGURAS = [("Strict-Transport-Security", "max-age=63072000"), ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
           ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer")]


def pagina(cuerpo, titulo="Ojo"):
    return f"<!doctype html><html><head><title>{titulo}</title></head><body>{cuerpo}</body></html>".encode()


def zip_real():
    memoria = io.BytesIO()
    with zipfile.ZipFile(memoria, "w") as z:
        z.writestr("index.php", "<?php")
    return memoria.getvalue()


def para_cualquier_origen(p):
    """El fallo de CORS: repetir el origen que llega y admitir credenciales."""
    origen = p.cabeceras["Origin"]
    return [("Access-Control-Allow-Origin", origen), ("Access-Control-Allow-Credentials", "true")] if origen else []


NO_EXISTE = (404, [TEXTO], pagina("<h1>404 No encontrado</h1>", "404"))


def principal(p, o):
    if p.ruta == "/":
        return 200, [TEXTO], pagina(f"""<a href="http://tienda.ojo.test:{o.http.puerto}/">Tienda</a> <a href="/sso">Entrar</a>
            <a href="/cuenta/borrar">Borrar cuenta</a> <a href="/entrar">Acceso</a> <a href="/salir?logout=1">Salir</a>""", "Inicio")
    if p.ruta == "/sso":
        return 302, [("Location", f"http://ajeno.test:{o.ajeno.puerto}/login")], b""
    if p.ruta == "/entrar":
        return 200, [TEXTO], pagina('<form action="/sesion" method="post"><input name="usuario"><input type="password" name="clave"></form>'
                                    '<form action="/subir" method="post"><input type="file" name="foto"></form>')
    if p.ruta == "/robots.txt":
        return 200, [("Content-Type", "text/plain")], b"User-agent: *\nDisallow: /privado/\nSitemap: /mapa.xml\n"
    if p.ruta == "/mapa.xml":
        return 200, [("Content-Type", "application/xml")], f"<urlset><url><loc>http://ojo.test:{o.http.puerto}/desde-el-mapa</loc></url></urlset>".encode()
    if p.ruta in ("/privado/", "/desde-el-mapa"):
        return 200, [TEXTO], pagina("ok")
    return NO_EXISTE


def tienda(p, o):
    base = [TEXTO, ("Server", "Apache/2.4.49 (Unix)"), ("X-Powered-By", "PHP/7.4.3")]
    if p.ruta == "/":
        return 200, base, pagina("""<script src="/js/jquery-1.12.4.min.js"></script><script src="/js/app.js"></script>
            <a href="/buscar?q=zapatos">b</a><a href="/producto?id=3">p</a><a href="/ir?url=/inicio">i</a><a href="/descargar?archivo=manual.pdf">d</a>
            <a href="/saludo?nombre=Ana">s</a><a href="/idioma?lang=es">l</a><a href="/api/perfil">api</a><a href="/admin/borrar-todo">x</a>""", "Tienda")
    if p.ruta == "/buscar":
        return 200, base, pagina(f"Resultados de {p.args.get('q', '')}")
    if p.ruta == "/producto":
        if p.args.get("id", "").count("'") % 2:
            return 500, base, pagina("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version")
        return 200, base, pagina("Producto 3")
    if p.ruta == "/ir":
        return 302, [*base, ("Location", p.args.get("url", "/"))], b""
    if p.ruta == "/descargar":
        archivo = p.args.get("archivo", "")
        return (200, base, PASSWD) if re.fullmatch(r"(\.\./){4,}etc/passwd", archivo) else (200, base, pagina("manual"))
    if p.ruta == "/saludo":
        cuenta = re.sub(r"\{\{(\d+)\*(\d+)\}\}", lambda m: str(int(m[1]) * int(m[2])), html.escape(p.args.get("nombre", "")))
        return 200, base, pagina(f"Hola {cuenta}")
    if p.ruta == "/idioma":
        return 200, [*base, ("Set-Cookie", "lang=" + unquote(p.args.get("lang", "")))], pagina("ok")
    if p.ruta == "/api/perfil":
        return 200, [("Content-Type", "application/json"), *para_cualquier_origen(p)], b'{"usuario": "ana"}'
    if p.ruta == "/js/app.js":
        return 200, [("Content-Type", "application/javascript")], f'fetch("/api/v2/interno?debug=1");var k="{CLAVE_STRIPE}";var h="http://api.ojo.test/";\n//# sourceMappingURL=app.js.map'.encode()
    if p.ruta == "/js/app.js.map":
        return 200, [("Content-Type", "application/json")], json.dumps({"version": 3, "sources": ["webpack:///src/admin/Panel.vue"], "sourcesContent": ["x"], "mappings": "A"}).encode()
    if p.ruta == "/js/jquery-1.12.4.min.js":
        return 200, [("Content-Type", "application/javascript")], b"/*! jQuery v1.12.4 */"
    if p.ruta == "/favicon.ico":
        return 200, [("Content-Type", "image/x-icon")], b"\0\0\1\0icono"
    return NO_EXISTE


def dev(p, o):
    archivos = {
        "/": (TEXTO, pagina("<h1>Index of /</h1><a href='../'>Parent Directory</a> <a href='/perfil.php'>perfil.php</a>", "Index of /")),
        "/.git/HEAD": (("Content-Type", "text/plain"), b"ref: refs/heads/main\n"),
        "/.git/config": (("Content-Type", "text/plain"), b"[core]\n\trepositoryformatversion = 0\n"),
        "/.env": (("Content-Type", "text/plain"), b"APP_ENV=local\nDB_PASSWORD=Sup3rS3cret0\n"),
        "/phpinfo.php": (TEXTO, pagina("<h1>PHP Version 8.1.2</h1><td>phpinfo()</td>", "phpinfo()")),
        "/backup.zip": (("Content-Type", "application/zip"), zip_real()),
        "/server-status": (TEXTO, pagina("<h1>Apache Server Status for dev.ojo.test</h1>", "Apache Status")),
        "/actuator/env": (("Content-Type", "application/json"), b'{"activeProfiles":["dev"],"propertySources":[{"name":"systemProperties"}]}'),
        "/swagger.json": (("Content-Type", "application/json"), b'{"swagger":"2.0","info":{"title":"x"},"paths":{"/usuarios":{}}}'),
    }
    if p.ruta == "/graphql" and p.metodo == "POST":
        return 200, [("Content-Type", "application/json")], b'{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Usuario"}]}}}'
    if p.ruta == "/perfil.php":  # nada en su dirección dice que devuelva datos
        return 200, [("Content-Type", "application/json"), *para_cualquier_origen(p)], b'{"usuario": "ana"}'
    if p.ruta in archivos:
        tipo, cuerpo = archivos[p.ruta]
        return 200, [tipo], cuerpo
    if p.ruta == "/admin":
        return 403, [TEXTO], pagina("Solo personal autorizado", "Prohibido")
    if p.ruta in ("/login", "/signin", "/dashboard"):
        return 200, [TEXTO], pagina("<form method=post><input type=password name=p></form>", "Identifícate")
    return NO_EXISTE


def segura(p, o):
    """Aplicación bien hecha: la misma página para cualquier ruta y todo escapado."""
    if p.ruta == "/ir":
        return 302, [*SEGURAS, ("Location", "/")], b""
    return 200, [TEXTO, *SEGURAS, ("Access-Control-Allow-Origin", "*")], pagina(
        f'<div id="app"></div><a href="/?q=hola">b</a><a href="/ir?url=/x">i</a><a href="/ver?archivo=a.txt">v</a> {html.escape(p.args.get("q", ""), quote=True)}', "Aplicación")


def trampa(p, o):
    """Sitio sano que parece vulnerable a quien no compara con la respuesta normal."""
    cuerpo = f"""<p>Has pedido {html.escape(unquote(p.objetivo), quote=True)}</p><p>Tutorial: «You have an error in your SQL syntax» y root:x:0:0:</p>
        <p>[core] repositoryformatversion, DB_PASSWORD=, phpinfo(), Index of /, NoSuchBucket</p><a href="/leer?id=1&archivo=guia.html&nombre=x">leer</a>"""
    return 200, [TEXTO, *SEGURAS], pagina(cuerpo, "Tutoriales")


def clon(p, o):
    return (200, [TEXTO, *SEGURAS], pagina("<p>Portal corporativo de bienvenida.</p>" * 30, "Portal")) if p.ruta == "/" else NO_EXISTE


def paginas(p, o):
    return 404, [TEXTO, ("Server", "GitHub.com")], pagina("<strong>There isn't a GitHub Pages site here.</strong>", "Site not found")


def api(p, o):
    return 200, [("Content-Type", "application/json"), *SEGURAS], b'{"estado":"ok"}'


SITIOS = {"ojo.test": principal, "tienda.ojo.test": tienda, "dev.ojo.test": dev, "segura.ojo.test": segura, "trampa.ojo.test": trampa,
          "paginas.ojo.test": paginas, "api.ojo.test": api, "tls.ojo.test": api, "oculto.ojo.test": api,
          **{f"clon{i}.ojo.test": clon for i in range(1, 5)}}

ZONA = [
    ("ojo.test", "SOA", "ns1.ojo.test admin.ojo.test 1 2 3 4 5"), ("ojo.test", "NS", "ns1.ojo.test"), ("ns1.ojo.test", "A", "127.0.0.1"),
    *[(n, "A", "127.0.0.1") for n in SITIOS if n != "paginas.ojo.test"], ("blog.ojo.test", "A", "127.0.0.1"),
    ("paginas.ojo.test", "CNAME", "fantasma.github.io"), ("fantasma.github.io", "A", "127.0.0.1"),
    ("nube.ojo.test", "CNAME", "desaparecida.azurewebsites.net"), ("interno.ojo.test", "A", "10.0.0.5"),
    ("dev-api.ojo.test", "A", "127.0.0.1"), ("*.comodin.ojo.test", "A", "127.0.0.1"),
    ("otra-empresa.test", "A", "93.184.216.34"),  # sale en un certificado del objetivo, pero vive en otra parte
]


class Objetivo:
    def __init__(self):
        self._carpeta = tempfile.TemporaryDirectory()
        self.http = ServidorHTTP(self._responder)
        self.https = ServidorHTTP(self._responder, tls=certificado(self._carpeta.name, cn="tls.ojo.test",
                                                                  sans=("DNS:tls.ojo.test", "DNS:oculto.ojo.test", "DNS:otra-empresa.test")))
        self.ajeno = ServidorHTTP(lambda p: (200, [], b"ajeno"))
        self.dns = ServidorDNS(ZONA, axfr=True)
        self.alcance = f"""
            @programa: Laboratorio
            @autorizacion: pruebas locales
            @cabecera: X-Bug-Bounty: prueba
            ojo.test:{self.http.puerto}
            *.ojo.test:{self.http.puerto}
            *.ojo.test:{self.https.puerto}
            127.0.0.1:{self.http.puerto}
            127.0.0.1:{self.https.puerto}
            !blog.ojo.test
            !ojo.test/cuenta/borrar
            !tienda.ojo.test/admin/borrar-todo"""

    def _responder(self, p):
        sitio = SITIOS.get(p.host)
        return sitio(p, self) if sitio else NO_EXISTE

    @property
    def peticiones(self):
        return self.http.peticiones + self.https.peticiones

    def url(self, host, ruta="", tls=False):
        return f"http{'s' if tls else ''}://{host}.ojo.test:{(self.https if tls else self.http).puerto}{ruta}"

    def cerrar(self):
        for servidor in (self.http, self.https, self.ajeno, self.dns):
            servidor.cerrar()
        self._carpeta.cleanup()


def contexto(caso, objetivo, alcance=None, **opciones):
    """Contexto real apuntando al laboratorio, sin límite de ritmo ni herramientas externas."""
    hosts = opciones.pop("hosts", {})  # y no el /etc/hosts de quien pase las pruebas
    opciones = {"ritmo": 2000, "externas": False, "sin": ["navegador"], "resolvers": [objetivo.dns.direccion], **opciones}
    ctx = Contexto(Alcance.de_texto(alcance or objetivo.alcance), Opciones(**opciones), Estado("Laboratorio"),
                   carpeta_temporal(caso), Consola(silenciosa=True))
    caso.addCleanup(ctx.cerrar)
    ctx.resolutor.hosts = hosts
    sin_esperas = mock.patch.object(udp, "ESPERA", 0.05)  # en el laboratorio no hay servicios UDP y todo está al lado
    sin_esperas.start()
    caso.addCleanup(sin_esperas.stop)
    return ctx


def con_sitio(caso, responder, *fases, alcance="{base}", **opciones):
    """Pasa esas fases por un sitio local hecho a medida. En el alcance, «{base}» es su dirección."""
    sitio = caso.enterContext(ServidorHTTP(responder))
    sitio.base = f"http://127.0.0.1:{sitio.puerto}"
    ctx = contexto(caso, types.SimpleNamespace(dns=caso.enterContext(ServidorDNS([]))), alcance.format(base=sitio.base), **opciones)
    for fase in fases:
        fase.ejecutar(ctx)
    return ctx, sitio


def contexto_de_web(caso, puerto, *rutas, **opciones):
    """Un sitio local ya sondeado, con esas rutas ya vistas por el rastreo."""
    base = f"http://127.0.0.1:{puerto}"
    ctx = contexto(caso, types.SimpleNamespace(dns=caso.enterContext(ServidorDNS([]))), alcance=f"127.0.0.1:{puerto}", **opciones)
    ctx.estado.webs[base] = {"host": "127.0.0.1", "puerto": puerto, "esquema": "http", "inicio": f"{base}/", "estado": 200, "redirige": "", "igual_que": "", "titulo": "", "tecnologias": {}}
    ctx.estado.urls = {base + r: ["enlace"] for r in rutas}
    return ctx
