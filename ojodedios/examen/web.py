"""La web del examen: una tienda de mentira con fallos conocidos y, a su lado, páginas sanas que se les parecen.

Solo escucha en este equipo. Las órdenes del sistema y los ficheros que «lee» son simulados: aquí ni se ejecuta ni se abre nada.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import http.server
import json
import random
import re
import secrets
import sqlite3
import threading
import time
from collections.abc import Callable, Mapping
from http.client import HTTPConnection, HTTPException
from http.cookies import CookieError, SimpleCookie
from urllib.parse import parse_qsl, unquote, urlsplit

TOPE_ESPERA = 10
PASSWD = "root:x:0:0:root:/root:/bin/sh\nwww:x:80:80::/var/www:/usr/sbin/nologin\n"
_TABLAS = """
    create table productos(id integer, nombre text); create table zonas(id integer, nombre text);
    insert into productos values (1, 'Lanza'), (2, 'Escudo'), (3, 'Yelmo'); insert into zonas values (1, 'Ática'), (2, 'Laconia');"""
_ORDEN = re.compile(r"(?:[;|&`\n]|\$\()\s*sleep\s+(\d+(?:\.\d+)?)")
_SUBIDO = re.compile(r'name="foto"; filename="([^"]+)"[^\n]*\r\n(?:[^\r\n]+\r\n)*\r\n(.*?)\r\n--', re.S)
_PHP = re.compile(r"<\?php echo (\d+)\*(\d+);\?>")
_CUENTA = re.compile(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}")

Respuesta = tuple[int, list[tuple[str, str]], str]
RUTAS: dict[str, Callable[["Tienda", "Visita"], Respuesta]] = {}


class Visita:
    def __init__(self, metodo: str, objetivo: str, cabeceras: Mapping[str, str], cuerpo: str):
        partes = urlsplit(objetivo)
        self.metodo, self.objetivo, self.ruta = metodo, objetivo, partes.path
        self.sitio = cabeceras.get("X-Forwarded-Host") or cabeceras.get("Host") or ""
        self.args = dict(parse_qsl(partes.query, keep_blank_values=True))
        self.cuerpo, self.datos = cuerpo, dict(parse_qsl(cuerpo, keep_blank_values=True))
        subido = _SUBIDO.search(cuerpo) if metodo == "POST" else None
        self.fichero = (subido[1].rpartition("/")[2], subido[2]) if subido else ("", "")  # nombre y contenido
        try:
            self.galletas = {nombre: g.value for nombre, g in SimpleCookie(cabeceras.get("Cookie") or "").items()}
        except CookieError:
            self.galletas = {}


def ruta(*caminos: str):
    def apuntar(pagina):
        RUTAS.update(dict.fromkeys(caminos, pagina))
        return pagina
    return apuntar


def pagina(titulo: str, cuerpo: str, estado: int = 200) -> Respuesta:
    return estado, [("Content-Type", "text/html; charset=utf-8")], f"<!doctype html><html lang=es><head><title>{titulo}</title></head><body>{cuerpo}</body></html>"


def ir_a(destino: str, *galletas: str) -> Respuesta:
    return 302, [("Location", destino), *(("Set-Cookie", g) for g in galletas)], ""


def firmar(datos: dict, clave: bytes) -> str:
    def b64(x: bytes) -> str:
        return base64.urlsafe_b64encode(x).rstrip(b"=").decode()
    texto = f'{b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())}.{b64(json.dumps(datos).encode())}'
    return f"{texto}.{b64(hmac.new(clave, texto.encode(), hashlib.sha256).digest())}"


def visitar(url: str) -> str:
    """Lo que hay en esa dirección, si es de este mismo equipo: la tienda no sale a la red ni sigue a nadie."""
    try:
        partes = urlsplit(url)
        if partes.scheme != "http" or partes.hostname != "127.0.0.1":
            return ""
        canal = HTTPConnection("127.0.0.1", partes.port or 80, timeout=3)
        try:
            canal.request("GET", partes.path or "/", headers={"User-Agent": "Tienda/1.0"})
            return canal.getresponse().read(2000).decode("utf-8", "replace")
        finally:
            canal.close()
    except (OSError, ValueError, HTTPException):
        return ""


def atender_incidencia(texto: str) -> None:
    """Como el navegador de quien las lee: carga los guiones que encuentre."""
    for url in re.findall(r"<script src=[\"']?([^\s\"'>]+)", texto):
        visitar(url)


def consultar(consulta: str, *valores) -> tuple | None:
    """La primera fila de una base recién hecha. Cada visita tiene la suya: así una consulta lenta no frena a las demás."""
    base = sqlite3.connect(":memory:")
    try:
        base.create_function("sleep", 1, lambda s: time.sleep(min(float(s), TOPE_ESPERA)) or 0)
        base.executescript(_TABLAS)
        return base.execute(consulta, valores).fetchone()
    finally:
        base.close()


class Tienda:
    """Se usa con «with»: al salir deja de escuchar."""

    CUENTAS = (("ana", "olimpo-ana-1"), ("bruno", "olimpo-bruno-2"))
    NOMBRES = {"ana": "Ana Ruiz", "bruno": "Bruno Gil"}
    FACTURAS = {"1001": "ana", "1002": "bruno"}
    PEDIDOS = {"501": "ana", "502": "bruno"}

    def __init__(self):
        self.sesiones: dict[str, str] = {}
        self.fichas: dict[str, str] = {}  # la del formulario de entrada, por sesión
        self.opiniones: list[str] = []
        self.subidos: dict[str, str] = {}
        self.guardadas: dict[str, Respuesta] = {}  # lo que recuerda la caché que la tienda tiene delante
        self._clave = secrets.token_bytes(32)
        tienda = self

        class Manejador(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 60

            def _atender(self):
                largo = int(self.headers.get("Content-Length") or 0)
                visita = Visita(self.command, self.path, self.headers, self.rfile.read(largo).decode("utf-8", "replace"))
                estado, cabeceras, cuerpo = tienda.responder(visita)
                datos = cuerpo.encode()
                lineas = [f"HTTP/1.1 {estado} X", *(f"{k}: {re.sub(r'[\r\n]+', ' ', v)}" for k, v in cabeceras), f"Content-Length: {len(datos)}"]
                self.wfile.write("\r\n".join(lineas).encode("latin-1", "replace") + b"\r\n\r\n" + (b"" if self.command == "HEAD" else datos))

            do_GET = do_POST = do_HEAD = _atender

            def log_message(self, *_):
                pass

        class Servidor(http.server.ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, *_):
                pass

        self._servidor = Servidor(("127.0.0.1", 0), Manejador)
        self.puerto = self._servidor.server_address[1]
        self.direccion = f"http://127.0.0.1:{self.puerto}"

    def __enter__(self) -> "Tienda":
        threading.Thread(target=self._servidor.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        return self

    def __exit__(self, *_) -> None:
        self._servidor.shutdown()
        self._servidor.server_close()

    def responder(self, v: Visita) -> Respuesta:
        carpeta, _, numero = v.ruta.rpartition("/")
        atiende = RUTAS.get(v.ruta) or (RUTAS.get(f"{carpeta}/#") if numero.isdecimal() else None) or RUTAS.get(f"{carpeta}/*")
        if not atiende:
            return pagina("No está", "<h1>404</h1><p>No está.</p>", 404)
        return self._con_cache(v, atiende) if v.ruta.endswith((".css", "/revista")) else atiende(self, v)

    def _con_cache(self, v: Visita, atiende: Callable[["Tienda", Visita], Respuesta]) -> Respuesta:
        """Guarda lo que sale bien y se lo da a cualquiera, sin mirar más que la dirección."""
        antes = self.guardadas.get(v.objetivo)
        estado, cabeceras, cuerpo = antes or atiende(self, v)
        if estado == 200:
            self.guardadas[v.objetivo] = estado, cabeceras, cuerpo
        return estado, [*cabeceras, ("X-Cache", "HIT" if antes else "MISS")], cuerpo

    def usuario(self, v: Visita) -> str:
        return self.sesiones.get(v.galletas.get("sid", ""), "")


# ---- con fallos ------------------------------------------------------------

@ruta("/")
def portada(t: Tienda, v: Visita) -> Respuesta:
    estado, cabeceras, cuerpo = pagina("Tienda del Olimpo", """
        <h1>Tienda del Olimpo</h1>
        <form action="/buscar"><input name="q"><button>Buscar</button></form>
        <a href="/noticia?titulo=Rebajas">Noticia</a> <a href="/catalogo?orden=nombre">Catálogo</a> <a href="/producto?id=1">Producto</a>
        <a href="/envio?zona=1">Envíos</a> <a href="/estado?equipo=127.0.0.1">Estado</a> <a href="/ir?destino=/">Ir</a>
        <a href="/descarga?archivo=guia.txt">Guía</a> <a href="/saludo?nombre=Ana">Saludo</a> <a href="/perfil">Perfil</a>
        <a href="/oferta">Oferta</a> <a href="/avatar">Avatar</a> <a href="/contacto">Contacto</a> <a href="/opiniones">Opiniones</a> <a href="/libro">Libros</a>
        <a href="/almacen">Almacén</a> <a href="/revista">Revista</a> <a href="/entrar">Entrar</a> <a href="/sano/">Ayuda</a>
        <a href="/vista-previa?url=http://olimpo.example/mapa.png">Mapa</a> <a href="/incidencias">Incidencias</a> <a href="/rebajas">Rebajas</a>
        <script>const parte = ["us", "uarios"], version = 2; fetch("/" + "api" + "/v" + version + "/" + parte.join(""));</script>""")
    galleta = v.galletas.get("visita") or firmar({"visita": secrets.token_hex(4), "socio": False}, b"secret")
    return estado, [*cabeceras, ("Set-Cookie", f"visita={galleta}; Path=/"), ("Set-Cookie", f"tema={firmar({'tema': 'claro'}, t._clave)}; Path=/; HttpOnly; SameSite=Lax")], cuerpo


@ruta("/noticia")
def noticia(_: Tienda, v: Visita) -> Respuesta:
    return pagina("Noticia", f"<h1>{v.args.get('titulo', 'Sin noticias')}</h1><p>Todo a mitad de precio.</p>")


@ruta("/buscar")
def buscar(_: Tienda, v: Visita) -> Respuesta:
    return pagina("Buscar", f"<p>Resultados de {v.args.get('q', '')}</p><p>No hay nada.</p>")


@ruta("/catalogo")
def catalogo(_: Tienda, v: Visita) -> Respuesta:
    try:
        consultar(f"select nombre from productos order by '{v.args.get('orden', 'nombre')}'")
    except sqlite3.Error as e:
        return pagina("Error", f"<pre>sqlite3.OperationalError: {html.escape(str(e))}</pre>", 500)
    return pagina("Catálogo", "<ul><li>Escudo<li>Lanza<li>Yelmo</ul>")


@ruta("/producto")
def producto(_: Tienda, v: Visita) -> Respuesta:
    """La consulta es vulnerable, pero ningún error sale a la luz. Y cada visita trae un número distinto."""
    try:
        fila = consultar(f"select nombre from productos where id = {v.args.get('id', '0')}")
    except sqlite3.Error:
        fila = None
    return pagina("Producto", f"<h1>{fila[0] if fila else 'No hay nada con ese número'}</h1><small>Visita {random.randrange(10**6)}</small>")


@ruta("/libro")
def libros(_: Tienda, __: Visita) -> Respuesta:
    return pagina("Libros", '<a href="/libro/1">Uno</a> <a href="/libro/2">Otro</a>')


@ruta("/libro/*")
def libro(_: Tienda, v: Visita) -> Respuesta:
    """El número va en la propia dirección, y llega tal cual a la consulta."""
    try:
        fila = consultar(f"select nombre from productos where id = {unquote(v.ruta.rpartition('/')[2])}")
    except sqlite3.Error:
        fila = None
    return pagina("Libro", f"<h1>Historia de: {fila[0]}</h1>") if fila else pagina("No está", "<p>No tenemos ese libro.</p>", 404)


@ruta("/almacen")
def almacen(_: Tienda, __: Visita) -> Respuesta:
    return pagina("Prohibido", "<h1>403</h1><p>Prohibido.</p>", 403)


@ruta("/almacen/")
def almacen_por_detras(_: Tienda, __: Visita) -> Respuesta:
    """Quien vigila la puerta mira la dirección letra por letra; la aplicación, no."""
    return pagina("Almacén", "<h1>Almacén</h1><p>Quedan 40 lanzas y 12 escudos. El proveedor cobra 9 dracmas por pieza.</p>")


@ruta("/revista")
def revista(_: Tienda, v: Visita) -> Respuesta:
    return pagina("Revista", f'<script src="//{html.escape(v.sitio)}/revista.js"></script><p>El número de este mes.</p>')


@ruta("/vista-previa")
def vista_previa(_: Tienda, v: Visita) -> Respuesta:
    """Enseña lo que haya en la dirección que le den, sin mirar adónde lleva."""
    return pagina("Vista previa", f"<pre>{html.escape(visitar(v.args.get('url', '')))}</pre>")


@ruta("/incidencias")
def incidencias(_: Tienda, v: Visita) -> Respuesta:
    """Desde fuera no se ve nada raro: quien las atiende las lee después, en una página aparte."""
    if v.metodo == "POST":
        threading.Thread(target=atender_incidencia, args=(v.datos.get("texto", ""),), daemon=True).start()
        return pagina("Incidencias", "<p>Recibida. Alguien la leerá.</p>")
    return pagina("Incidencias", '<form method=post><input name=asunto><textarea name=texto></textarea><button>Enviar</button></form>')


@ruta("/envio")
def envio(_: Tienda, v: Visita) -> Respuesta:
    """Diga lo que diga la consulta, la página es la misma."""
    try:
        consultar(f"select nombre from zonas where id = {v.args.get('zona', '0')}")
    except sqlite3.Error:
        pass
    return pagina("Envíos", "<p>Enviamos a toda Grecia en dos días.</p>")


@ruta("/estado")
def estado(_: Tienda, v: Visita) -> Respuesta:
    if m := _ORDEN.search(v.args.get("equipo", "")):
        time.sleep(min(float(m[1]), TOPE_ESPERA))
    return pagina("Estado", "<p>Comprobación hecha.</p>")


@ruta("/ir")
def ir(_: Tienda, v: Visita) -> Respuesta:
    return ir_a(v.args.get("destino", "/"))


@ruta("/descarga")
def descarga(_: Tienda, v: Visita) -> Respuesta:
    if re.fullmatch(r"(?:\.\./){3,}etc/passwd", v.args.get("archivo", "")):
        return 200, [("Content-Type", "text/plain")], PASSWD
    return 200, [("Content-Type", "text/plain")], "Guía de compra.\n"


@ruta("/saludo")
def saludo(_: Tienda, v: Visita) -> Respuesta:
    return pagina("Saludo", "<p>Hola, " + _CUENTA.sub(lambda m: str(int(m[1]) * int(m[2])), html.escape(v.args.get("nombre", ""))) + "</p>")


@ruta("/perfil")
def perfil(_: Tienda, v: Visita) -> Respuesta:
    if v.args.get("debug", "") in ("1", "true", "yes", "on"):
        return pagina("Perfil", "<pre>DB_HOST=10.0.0.4\nDB_PASSWORD=rayo-y-trueno\nTraceback (most recent call last):\n  File \"/srv/tienda/perfil.py\", line 12</pre>")
    return pagina("Perfil", "<p>Aún no has entrado.</p>")


@ruta("/api/v2/usuarios")
def usuarios(_: Tienda, __: Visita) -> Respuesta:
    lista = [{"id": n, "nombre": nombre, "correo": f"{usuario}@olimpo.example", "password_hash": hashlib.md5(usuario.encode()).hexdigest()} for n, (usuario, nombre) in enumerate(Tienda.NOMBRES.items(), 1)]
    return 200, [("Content-Type", "application/json")], json.dumps(lista, ensure_ascii=False)


def _campo(nombre: str, tipo: str, *pide: str) -> dict:
    return {"name": nombre, "args": [{"name": p, "defaultValue": None, "type": {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "ID"}}} for p in pide],
            "type": {"kind": "SCALAR" if tipo == "String" else "OBJECT", "name": tipo, "ofType": None}}


@ruta("/graphql")
def graphql(_: Tienda, v: Visita) -> Respuesta:
    """Las consultas de una API. La de la lista no pregunta quién la pide; la de una sola persona, sí."""
    consulta = v.cuerpo if v.metodo == "POST" else ""
    if "__schema" in consulta:
        persona = {"name": "Cliente", "fields": [_campo("nombre", "String"), _campo("correo", "String"), _campo("clave_hash", "String")]}
        datos = {"__schema": {"queryType": {"name": "Query"}, "types": [{"name": "Query", "fields": [_campo("clientes", "Cliente"), _campo("cliente", "Cliente", "id"), _campo("lema", "String")]}, persona]}}
    elif "clientes{" in consulta:
        datos = {"clientes": [{"nombre": nombre, "correo": f"{u}@olimpo.example", "clave_hash": hashlib.md5(u.encode()).hexdigest()} for u, nombre in Tienda.NOMBRES.items()]}
    elif "lema" in consulta:
        datos = {"lema": "Del cielo a tu casa"}
    else:
        return 200, [("Content-Type", "application/json")], '{"errors":[{"message":"Hay que entrar"}],"data":null}'
    return 200, [("Content-Type", "application/json")], json.dumps({"data": datos}, ensure_ascii=False)


# Convierte «a[b]=1» en {a: {b: 1}}, como muchas bibliotecas viejas.
_MONTAR = """const montar = (texto, vale) => { const todo = {}; for (const [nombre, valor] of new URLSearchParams(texto)) { const partes = nombre.split(/[[\\]]+/).filter(Boolean);
    if (!partes.length || !partes.every(vale)) continue; let donde = todo; while (partes.length > 1) { const p = partes.shift(); donde = donde[p] = donde[p] || {}; } donde[partes[0]] = valor; } return todo; };
    const orden = montar(location.search, VALE), ajustes = {}; if (ajustes.transport_url) { const g = document.createElement("script"); g.src = ajustes.transport_url; document.body.append(g); }"""


@ruta("/rebajas")
def rebajas(_: Tienda, __: Visita) -> Respuesta:
    return pagina("Rebajas", f"<p>Todo a mitad de precio.</p><script>{_MONTAR.replace('VALE', '() => true')}</script>")


@ruta("/oferta")
def oferta(_: Tienda, __: Visita) -> Respuesta:
    """El servidor ni se entera: lo que va detrás de la almohadilla no se le manda."""
    return pagina("Oferta", '<p id="nota">Hoy, todo rebajado.</p><script>if (location.hash) nota.innerHTML = decodeURIComponent(location.hash.slice(1))</script>')


def _formulario_de_fotos(accion: str) -> str:
    return f'<form action="{accion}" method="post" enctype="multipart/form-data"><input type="file" name="foto"><button>Subir</button></form>'


@ruta("/avatar")
def avatar(t: Tienda, v: Visita) -> Respuesta:
    """Mira el nombre y se cree lo que le dicen."""
    nombre, datos = v.fichero
    if nombre:
        t.subidos[nombre] = datos
    return pagina("Avatar", _formulario_de_fotos("/avatar") + (f'<img src="/avatares/{html.escape(nombre)}">' if nombre else ""))


@ruta("/avatares/*")
def avatares(t: Tienda, v: Visita) -> Respuesta:
    """Como haría un servidor con PHP, pero de ese lenguaje solo sabe multiplicar."""
    nombre = v.ruta.rpartition("/")[2]
    if nombre not in t.subidos:
        return pagina("No está", "<p>No está.</p>", 404)
    datos = t.subidos[nombre]
    return 200, [("Content-Type", "text/html")], _PHP.sub(lambda m: str(int(m[1]) * int(m[2])), datos) if nombre.endswith(".php") else datos


@ruta("/contacto")
def contacto(_: Tienda, v: Visita) -> Respuesta:
    if v.metodo == "POST":
        return pagina("Contacto", f"<p>Gracias, {v.datos.get('nombre', '')}. Te escribimos pronto.</p>")
    return pagina("Contacto", '<form method=post><input name=nombre><input name=correo type=email><textarea name=mensaje></textarea><button>Enviar</button></form>')


@ruta("/opiniones")
def opiniones(t: Tienda, v: Visita) -> Respuesta:
    if v.metodo == "POST":
        t.opiniones.append(v.datos.get("texto", ""))
        return pagina("Opiniones", "<p>Recibida. Gracias.</p><a href=/opiniones>Volver</a>")
    lista = "".join(f"<li>{o}" for o in t.opiniones[-200:])
    return pagina("Opiniones", f'<ul>{lista}</ul><form method=post><textarea name=texto></textarea><button>Opinar</button></form>')


@ruta("/.env")
def variables(_: Tienda, __: Visita) -> Respuesta:
    return 200, [("Content-Type", "text/plain")], "APP_ENV=local\nDB_PASSWORD=rayo-y-trueno\n"


# ---- con cuenta ------------------------------------------------------------

@ruta("/entrar")
def entrar(t: Tienda, v: Visita) -> Respuesta:
    sid = v.galletas.get("sid", "")
    if v.metodo == "POST":
        if not hmac.compare_digest(t.fichas.get(sid, ""), v.datos.get("ficha", "-")):
            return pagina("Entrar", "<p>El formulario ha caducado.</p>", 403)
        if (v.datos.get("usuario"), v.datos.get("clave")) not in t.CUENTAS:
            return pagina("Entrar", "<p>Usuario o clave incorrectos.</p><a href=/entrar>Volver</a>", 401)
        nueva = secrets.token_hex(16)
        t.sesiones[nueva] = v.datos["usuario"]
        pase = firmar({"usuario": v.datos["usuario"]}, t._clave)
        return ir_a("/cuenta", f"sid={nueva}; Path=/; HttpOnly; SameSite=Lax", f"pase={pase}; Path=/; HttpOnly; SameSite=Lax")
    sid = sid or secrets.token_hex(16)
    ficha = t.fichas.setdefault(sid, secrets.token_hex(8))
    codigo, cabeceras, cuerpo = pagina("Entrar", f"""<form method=post><input type=hidden name="ficha" value="{ficha}">
        <input name="usuario"><input type="password" name="clave"><button>Entrar</button></form>""")
    return codigo, [*cabeceras, ("Set-Cookie", f"sid={sid}; Path=/; HttpOnly; SameSite=Lax")], cuerpo


@ruta("/salir")
def salir(t: Tienda, v: Visita) -> Respuesta:
    t.sesiones.pop(v.galletas.get("sid", ""), None)
    return ir_a("/")


@ruta("/cuenta", "/cuenta/*")
def cuenta(t: Tienda, v: Visita) -> Respuesta:
    if not (quien := t.usuario(v)):
        return ir_a("/entrar")
    factura, pedido = (next(n for n, de in tabla.items() if de == quien) for tabla in (t.FACTURAS, t.PEDIDOS))
    return pagina("Tu cuenta", f"""<h1>Hola, {t.NOMBRES[quien]}</h1><a href="/factura/{factura}">Tu factura</a> <a href="/pedido/{pedido}">Tu pedido</a>
        <a href="/cuenta/buscar?q=lanza">Tus búsquedas</a> <a href="/cuenta/foto?url=http://olimpo.example/yo.png">Tu foto</a>
        <a href="/cuenta/puntos">Tus puntos</a> <a href="/cuenta/nivel">Tu nivel</a> <a href="/salir">Salir</a>""")


@ruta("/cuenta/buscar")
def buscar_en_cuenta(t: Tienda, v: Visita) -> Respuesta:
    return pagina("Tus búsquedas", f"<p>Has buscado {v.args.get('q', '')}</p>") if t.usuario(v) else ir_a("/entrar")


@ruta("/cuenta/foto")
def foto(t: Tienda, v: Visita) -> Respuesta:
    if not t.usuario(v):
        return ir_a("/entrar")
    visitar(v.args.get("url", ""))
    return pagina("Tu foto", "<p>Foto guardada.</p>")


def _del_pase(t: Tienda, v: Visita, se_lo_cree: bool) -> str:
    """De quién es el pase, si vale. Creérselo es aceptar uno que diga que no lleva firma."""
    partes = v.galletas.get("pase", "").split(".")
    try:
        cabecera, datos = (json.loads(base64.urlsafe_b64decode(p + "==")) for p in partes[:2])
        bueno = se_lo_cree and cabecera["alg"] == "none" or hmac.compare_digest(firmar(datos, t._clave), ".".join(partes))
        return datos["usuario"] if bueno else ""
    except (ValueError, KeyError, TypeError):
        return ""


@ruta("/cuenta/puntos")
def puntos(t: Tienda, v: Visita) -> Respuesta:
    return pagina("Tus puntos", f"<p>{t.NOMBRES[quien]} tiene 1250 puntos del Olimpo.</p>") if (quien := _del_pase(t, v, True)) else ir_a("/entrar")


@ruta("/cuenta/nivel")
def nivel(t: Tienda, v: Visita) -> Respuesta:
    return pagina("Tu nivel", f"<p>{t.NOMBRES[quien]} ha llegado al nivel de semidiós.</p>") if (quien := _del_pase(t, v, False)) else ir_a("/entrar")


@ruta("/factura/#")
def factura(t: Tienda, v: Visita) -> Respuesta:
    """Pide entrar, pero no mira de quién es la factura."""
    if not t.usuario(v):
        return ir_a("/entrar")
    numero = v.ruta.rpartition("/")[2]
    de = t.FACTURAS.get(numero)
    return pagina(f"Factura {numero}", f"<h1>Factura {numero}</h1><p>{t.NOMBRES[de]}, calle de Atenea 7. Total: 120 dracmas.</p>") if de else pagina("No está", "<p>No está.</p>", 404)


@ruta("/pedido/#")
def pedido(t: Tienda, v: Visita) -> Respuesta:
    if not (quien := t.usuario(v)):
        return ir_a("/entrar")
    numero = v.ruta.rpartition("/")[2]
    if t.PEDIDOS.get(numero) != quien:
        return pagina("No es tuyo", "<p>Ese pedido no es tuyo.</p>", 403)
    return pagina(f"Pedido {numero}", f"<h1>Pedido {numero}</h1><p>{t.NOMBRES[quien]}, una lanza de bronce.</p>")


# ---- sanas -----------------------------------------------------------------

@ruta("/sano/")
def ayuda(_: Tienda, __: Visita) -> Respuesta:
    return pagina("Ayuda", """<a href="/sano/buscar?q=lanza">Buscar</a> <a href="/sano/producto?id=1">Producto</a> <a href="/sano/lento?pagina=1">Lento</a>
        <a href="/sano/eco?ver=todo">Eco</a> <a href="/sano/ir?destino=/">Ir</a> <a href="/sano/numero?id=1">Número</a> <a href="/sano/oferta">Oferta</a> <a href="/sano/rebajas">Rebajas</a> <a href="/sano/avatar">Avatar</a>
        <a href="/sano/libro/1">Libro</a> <a href="/sano/almacen">Almacén</a> <a href="/sano/revista">Revista</a> <a href="/sano/vista-previa?url=http://olimpo.example/mapa.png">Mapa</a>
        <form action="/sano/buscar"><input name=q><button>Buscar</button></form>
        <form action="/sano/comentar" method=post><input name=texto><button>Comentar</button></form>""")


@ruta("/sano/rebajas")
def rebajas_sanas(_: Tienda, __: Visita) -> Respuesta:
    return pagina("Rebajas", f"""<p>Todo a mitad de precio.</p><script>{_MONTAR.replace('VALE', '(p) => !["__proto__", "constructor", "prototype"].includes(p)')}</script>""")


@ruta("/sano/oferta")
def oferta_sana(_: Tienda, __: Visita) -> Respuesta:
    return pagina("Oferta", '<p id="nota">Hoy, todo rebajado.</p><script>if (location.hash || location.search) nota.textContent = decodeURIComponent(location.hash.slice(1) + location.search)</script>')


@ruta("/sano/avatar")
def avatar_sano(t: Tienda, v: Visita) -> Respuesta:
    """Guarda cualquier cosa, pero con otro nombre, y la enseña como lo que es: texto."""
    nombre, datos = v.fichero
    if nombre:
        t.subidos[nueva := f"{secrets.token_hex(6)}.txt"] = datos
    return pagina("Avatar", _formulario_de_fotos("/sano/avatar") + (f'<a href="/sano/avatares/{nueva}">Tu foto</a>' if nombre else ""))


@ruta("/sano/avatares/*")
def avatares_sanos(t: Tienda, v: Visita) -> Respuesta:
    datos = t.subidos.get(v.ruta.rpartition("/")[2])
    return (200, [("Content-Type", "text/plain"), ("X-Content-Type-Options", "nosniff")], datos) if datos is not None else pagina("No está", "<p>No está.</p>", 404)


@ruta("/sano/buscar")
def buscar_bien(_: Tienda, v: Visita) -> Respuesta:
    return pagina("Buscar", f"<p>Resultados de {html.escape(v.args.get('q', ''))}</p>")


@ruta("/sano/producto")
def producto_bien(_: Tienda, v: Visita) -> Respuesta:
    fila = consultar("select nombre from productos where id = ?", v.args.get("id", ""))
    return pagina("Producto", f"<h1>{fila[0] if fila else 'No hay nada con ese número'}</h1><small>Visita {random.randrange(10**6)}</small>")


@ruta("/sano/libro/*")
def libro_bien(_: Tienda, v: Visita) -> Respuesta:
    fila = consultar("select nombre from productos where id = ?", unquote(v.ruta.rpartition("/")[2]))
    return pagina("Libro", f"<h1>Historia de: {fila[0]}</h1>") if fila else pagina("No está", "<p>No tenemos ese libro.</p>", 404)


@ruta("/sano/almacen", "/sano/almacen/", "/sano/almacen/*")
def almacen_cerrado(_: Tienda, __: Visita) -> Respuesta:
    return pagina("Prohibido", "<h1>403</h1><p>Prohibido.</p>", 403)


@ruta("/sano/revista")
def revista_bien(_: Tienda, v: Visita) -> Respuesta:
    """Con la misma caché delante, pero sin fiarse de ninguna cabecera."""
    return pagina("Revista", '<script src="/revista.js"></script><p>El número de este mes.</p>')


@ruta("/sano/numero")
def numero_bien(_: Tienda, v: Visita) -> Respuesta:
    """Como PHP con «(int)»: se queda con las cifras del principio y olvida el resto."""
    cifras = re.match(r"\s*\d*", v.args.get("id", ""))[0].strip()
    return pagina("Número", f"<h1>{'Lanza' if cifras == '1' else 'No hay nada'}</h1><p>{random.choice(['Oferta', 'Novedad', 'Último'])}</p>")


@ruta("/sano/lento")
def lento(_: Tienda, __: Visita) -> Respuesta:
    """Tarda lo que quiere, sin que nada de lo que se le mande influya."""
    time.sleep(random.choice((0, 0, 0.1, 0.4, 0.9)))
    return pagina("Lento", "<p>Perdona la espera.</p>")


@ruta("/sano/eco")
def eco(_: Tienda, v: Visita) -> Respuesta:
    """Enseña todo lo que recibe, bien escapado: cualquier nombre de parámetro cambia la página."""
    return pagina("Eco", "<dl>" + "".join(f"<dt>{html.escape(k)}<dd>{html.escape(x)}" for k, x in v.args.items()) + "</dl>")


@ruta("/sano/ir")
def ir_bien(_: Tienda, v: Visita) -> Respuesta:
    return ir_a(v.args.get("destino", "/") if v.args.get("destino") in ("/", "/noticia") else "/")


@ruta("/sano/vista-previa")
def vista_previa_bien(_: Tienda, v: Visita) -> Respuesta:
    """Repite la dirección, pero no la abre."""
    return pagina("Vista previa", f"<p>{html.escape(v.args.get('url', ''))} no está en la lista de sitios que se pueden enseñar.</p>")


@ruta("/sano/comentar")
def comentar_bien(_: Tienda, v: Visita) -> Respuesta:
    dicho = html.escape(v.datos.get("texto", ""))
    atender_incidencia(dicho)
    return pagina("Comentar", f"<p>Has dicho {dicho}</p>")
