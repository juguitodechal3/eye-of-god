"""El servidor de la ventana. Solo lo oye este equipo y solo obedece a quien tiene la clave.

Aquí se ven fallos sin parchear y se lanzan escaneos, y cualquier página abierta en el navegador puede
llamar a 127.0.0.1. Por eso cada orden necesita una clave que cambia en cada arranque, y el informe, que
lleva textos escritos por el objetivo, se abre en una caja sin acceso a nada de esto.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import secrets
import subprocess
import sys
import threading
import time
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from urllib.parse import parse_qs, urlsplit

from .. import arte, externas, gustos, importar, informe
from ..escaneo import RITMO, ErrorUso, apodo, cargar
from ..informe import exportar as exp, grafo
from ..informe.texto import SEVERIDAD
from ..oraculo import ErrorOraculo, llaves
from ..oraculo.motores import MOTORES, modelos
from ..panteon import DIOSES
from . import panel, pedido
from .charla import Charla
from .trabajo import Trabajo

MAXIMO_CUERPO = 128 * 1024
_PAQUETE = resources.files(__package__.partition(".")[0])
_HTML, _CSS, _JS = "text/html; charset=utf-8", "text/css; charset=utf-8", "text/javascript; charset=utf-8"
ESTATICOS = {
    "/": ("programa/web/index.html", _HTML), "/programa.css": ("programa/web/programa.css", _CSS), "/tema.css": ("informe/tema.css", _CSS),
    **{f"/{nombre}.js": (f"programa/web/{nombre}.js", _JS) for nombre in ("dioses", "render", "arte", "sonido", "charla", "panel", "programa")},
    **{f"/modelos/{clave}.webp": (f"programa/web/modelos/{clave}.webp", "image/webp") for clave in (*DIOSES, "kratos_joven")},
    "/icono.svg": ("informe/icono.svg", "image/svg+xml"),
    "/lapidaria.woff": ("informe/lapidaria.woff", "font/woff"),
}
_CACHE_ESTATICOS: dict[str, bytes] = {}
# Los colores de cada dios, para quien los lleve puestos. En papel no: ahí mandan los de imprimir.
PALETAS = "@media screen {{\n{}\n}}\n".format("\n".join(f'  [data-colores="{clave}"] {{ {dios.estilo} }}' for clave, dios in DIOSES.items())).encode()
POLITICA = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; frame-src 'self'; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
# Sin «allow-same-origin» el informe es de un sitio que no existe: no puede leer la clave ni dar órdenes.
POLITICA_INFORME = "sandbox allow-scripts allow-popups allow-popups-to-escape-sandbox; frame-ancestors 'self'"
_registro = logging.getLogger("eyeofgod")


def abrir_fuera(destino: str) -> None:
    """Abre una web, un fichero o una carpeta con lo que el escritorio use para eso."""
    subprocess.Popen(["xdg-open", destino], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


class _Rechazo(Exception):
    """Una respuesta que no es la buena: código HTTP y motivo."""

    def __init__(self, codigo: int, motivo: str):
        super().__init__(motivo)
        self.codigo = codigo


class Servidor(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, trabajo: Trabajo):
        super().__init__(("127.0.0.1", 0), _Peticion)
        self.trabajo, self.charla = trabajo, Charla()
        self.clave = secrets.token_urlsafe(32)
        self.puerto = self.server_address[1]
        self.sitio = f"127.0.0.1:{self.puerto}"
        self.ultima_orden = time.monotonic()

    @property
    def direccion(self) -> str:
        """La clave va detrás de la almohadilla: esa parte el navegador no se la manda a nadie."""
        return f"http://{self.sitio}/#{self.clave}"

    def empezar(self) -> None:
        threading.Thread(target=self.serve_forever, args=(0.1,), name="servidor", daemon=True).start()

    def cerrar(self) -> None:
        self.charla.cerrar()
        self.trabajo.guardar_cola()
        self.shutdown()
        self.server_close()

    def direccion_informe(self, id_: str) -> str:
        """Un marco no puede mandar la clave en una cabecera: cada informe lleva una firma que solo sirve para él."""
        return f"/informe/{id_}/{self._firma(id_)}"

    def direccion_grafo(self, id_: str) -> str:
        return f"/grafo/{id_}/{self._firma(id_, 'grafo')}"

    def _firma(self, id_: str, tipo: str = "informe") -> str:
        return base64.urlsafe_b64encode(hmac.digest(self.clave.encode(), f"{tipo}:{id_}".encode(), hashlib.sha256)).decode().rstrip("=")

    def informe_de(self, ruta: str) -> str:
        id_, _, firma = ruta.removeprefix("/informe/").rpartition("/")
        if not hmac.compare_digest(firma.encode(), self._firma(id_).encode()):
            raise _Rechazo(404, "Aquí no hay nada.")
        return self.trabajo.informe(id_)

    def grafo_de(self, ruta: str) -> str:
        id_, _, firma = ruta.removeprefix("/grafo/").rpartition("/")
        if not hmac.compare_digest(firma.encode(), self._firma(id_, "grafo").encode()):
            raise _Rechazo(404, "Aquí no hay nada.")
        carpeta, estado = cargar(self.trabajo.carpeta(id_))
        return grafo.renderizar_html(estado, carpeta)

    def handle_error(self, request, client_address) -> None:
        if not isinstance(sys.exception(), OSError):  # que la ventana corte a medias es normal
            _registro.exception("fallo al atender a la ventana")

    # ---- órdenes -----------------------------------------------------------

    def inicio(self, _: dict) -> dict:
        """Lo que la portada necesita saber una vez."""
        return {"severidades": SEVERIDAD, "ritmos": {permiso: f"{ritmo:g}" for permiso, ritmo in ({"": RITMO} | pedido.RITMOS).items()},
                "herramientas": [{"nombre": e.nombre, "lista": bool(externas.instalada(e.nombre))} for e in externas.CATALOGO],
                "anteriores": [self._con_informe(e) for e in self.trabajo.anteriores()]}

    def avance(self, datos: dict) -> dict:
        desde = datos.get("desde", ["0"])[0]
        ahora = self.trabajo.avance(int(desde) if desde.isdecimal() else 0)
        return self._con_informe(ahora) | {"acabados": [self._con_informe(e) for e in ahora["acabados"]]} if ahora else {"animo": "calma"}

    def _con_informe(self, escaneo: dict) -> dict:
        return escaneo | {"informe": self.direccion_informe(escaneo["id"]), "grafo": self.direccion_grafo(escaneo["id"])}

    def alcance(self, datos: dict) -> dict:
        return pedido.explicar(datos)

    def escanear(self, datos: dict) -> dict:
        """Con «cola», espera su turno si hay otro en marcha: entonces no hay «id» todavía."""
        que = pedido.leer(datos)
        return {"id": self.trabajo.encolar(que) if datos.get("cola") is True else self.trabajo.escanear(que)}

    def quitar(self, datos: dict) -> dict:
        self.trabajo.quitar(datos.get("numero"))
        return {}

    def seguir_cola(self, _: dict) -> dict:
        return {"id": self.trabajo.seguir_cola()}

    def traer(self, datos: dict) -> dict:
        return panel.traer(datos.get("direccion"))

    def repetir(self, datos: dict) -> dict:
        return {"id": self.trabajo.repetir(datos.get("id"))}

    def seguir(self, datos: dict) -> dict:
        return {"id": self.trabajo.seguir(datos.get("id"))}

    def parar(self, _: dict) -> dict:
        self.trabajo.parar()
        return {}

    def abrir(self, datos: dict) -> dict:
        """La carpeta en el gestor de ficheros, o el informe en el navegador."""
        carpeta = self.trabajo.carpeta(datos.get("id"))
        if datos.get("que") == "informe":
            destino = informe.escribir(cargar(carpeta)[1], carpeta)
        elif datos.get("que") == "carpeta":
            destino = carpeta
        else:
            raise ErrorUso("No sé abrir eso.")
        try:
            abrir_fuera(str(destino))
        except OSError:
            raise ErrorUso(f"Este equipo no sabe con qué abrirlo. Está en {destino}") from None
        return {}

    # Con un escaneo ya hecho. Lo que se lee llega en la dirección, y cada dato es una lista.

    def fallos(self, datos: dict) -> dict:
        return panel.fallos(self._de(datos))

    def reporte(self, datos: dict) -> dict:
        return panel.reporte(self._de(datos), datos.get("fallo", [""])[0], datos.get("idioma") == ["en"])

    def comparar(self, datos: dict) -> dict:
        return panel.comparar(self._de(datos), self.trabajo.carpeta(datos["con"][0]) if datos.get("con") else None)

    def nombres(self, datos: dict) -> dict:
        return panel.nombres(self._de(datos))

    def vigilado(self, datos: dict) -> dict:
        return panel.vigilado(self._de(datos))

    def exportar(self, datos: dict) -> dict:
        formato = datos.get("formato", [""])[0]
        if formato not in exp.FORMATOS:
            raise ErrorUso(f"Formato desconocido: elige {', '.join(exp.FORMATOS)}.")
        carpeta, estado = cargar(self._de(datos))
        tipos = {"sarif": "application/sarif+json; charset=utf-8", "json": "application/json; charset=utf-8", "csv": "text/csv; charset=utf-8"}
        return {"contenido": exp.exportar(estado, formato, carpeta), "nombre": f"{apodo(estado.programa) or 'escaneo'}.{formato}", "tipo": tipos[formato]}

    def _de(self, datos: dict):
        return self.trabajo.carpeta(datos.get("id", [""])[0])

    def marcar(self, datos: dict) -> dict:
        return panel.marcar(self.trabajo.carpeta(datos.get("id")), datos.get("fallo"), datos.get("estado"), datos.get("nota"))

    def apuntar(self, datos: dict) -> dict:
        return panel.apuntar(self.trabajo.carpeta(datos.get("id")))

    def borrar_nombres(self, datos: dict) -> dict:
        return panel.borrar_nombres(self.trabajo.carpeta(datos.get("id")))

    def vigilar(self, datos: dict) -> dict:
        return panel.vigilar(self.trabajo.carpeta(datos.get("id")), datos.get("cada"), self.trabajo.raiz)

    def ver_gustos(self, _: dict) -> dict:
        """Cómo está todo, cómo venía y a quién se puede elegir."""
        dioses = {clave: {"nombre": d.nombre, "titulo": d.titulo, "lema": d.lema} for clave, d in DIOSES.items()}
        dioses[gustos.AZAR] = {"nombre": "Al azar", "titulo": "Uno cualquiera cada vez que abres", "lema": ""}
        return _elegido(gustos.cargar()) | {"como_venia": asdict(gustos.Gustos()), "dioses": {clave: d | arte.retrato(clave)._asdict() for clave, d in dioses.items()}}

    def cambiar_gustos(self, datos: dict) -> dict:
        try:
            return _elegido(gustos.cambiar(datos))
        except ValueError as e:
            raise ErrorUso(str(e)) from None
        except OSError as e:
            raise ErrorUso(f"No se ha podido guardar en {gustos.FICHERO}: {e.strerror}") from None

    def voces(self, _: dict) -> dict:
        """Quién puede pensar por el dios, adónde va lo que se le cuenta y qué le falta para poder."""
        return {"voces": {clave: {"llega": m.llega, "falta": m.falta()} | ({"llave": self._llave(clave)} if clave in llaves.ENTORNO else {}) for clave, m in MOTORES.items()}}

    @staticmethod
    def _llave(voz: str) -> dict:
        """Si hay clave y dónde se saca. La clave no: de aquí no sale."""
        try:
            direccion = llaves.comprobar_direccion(llaves.direccion(), False) if voz == "compat" else ""
        except ValueError:  # no hay, o la del entorno está mal escrita: podría llevar dentro una contraseña
            direccion = ""
        return {"puesta": llaves.puesta(voz), "guardado": llaves.algo_guardado(voz), "donde": MOTORES[voz].donde, "modelo": MOTORES[voz].modelo, "direccion": direccion}

    def llave(self, datos: dict) -> dict:
        try:
            if datos.get("quitar") is True:
                llaves.quitar(datos.get("voz"))
            else:
                llaves.guardar(datos.get("voz"), datos.get("clave"), datos.get("direccion", ""))
        except ValueError as e:
            raise ErrorUso(str(e)) from None
        except OSError as e:
            raise ErrorUso(f"No se ha podido guardar en {llaves.FICHERO}: {e.strerror}") from None
        return {}

    def ver_modelos(self, datos: dict) -> dict:
        try:
            return {"modelos": modelos(datos.get("voz"))}
        except ErrorOraculo as e:
            raise ErrorUso(str(e)) from None

    def preguntar(self, datos: dict) -> dict:
        self.charla.preguntar(self.trabajo.carpeta(datos.get("id")), datos.get("pregunta", ""))
        return {}

    def callar(self, _: dict) -> dict:
        self.charla.callar()
        return {}

    def dicho(self, datos: dict) -> dict:
        return self.charla.ver(self._de(datos).resolve())

    def importar_esquema(self, datos: dict) -> dict:
        contenido = datos.get("contenido")
        if not isinstance(contenido, str) or not contenido.strip():
            raise ErrorUso("Falta el contenido del esquema JSON.")
        if len(contenido.encode("utf-8", "replace")) > 950 * 1024:
            raise ErrorUso("El esquema es demasiado grande.")
        try:
            esquema = importar.importar_texto(contenido)
        except ValueError as e:
            raise ErrorUso(f"No se ha podido leer el esquema: {e}.") from None
        return {"tipo": esquema.tipo, "total": len(esquema.rutas), "hosts": list(esquema.hosts), "semillas": importar.semillas_de(esquema)}

    LEER = {"inicio": inicio, "avance": avance, "gustos": ver_gustos, "voces": voces, "dicho": dicho, "fallos": fallos, "reporte": reporte, "comparar": comparar, "nombres": nombres, "vigilado": vigilado, "exportar": exportar}
    MANDAR = {"preguntar": preguntar, "callar": callar, "alcance": alcance, "traer": traer, "escanear": escanear, "quitar": quitar, "seguir-cola": seguir_cola, "repetir": repetir, "seguir": seguir,
              "parar": parar, "abrir": abrir, "marcar": marcar, "apuntar": apuntar, "borrar-nombres": borrar_nombres, "vigilar": vigilar, "gustos": cambiar_gustos, "llave": llave, "modelos": ver_modelos,
              "importar": importar_esquema}


class _Peticion(BaseHTTPRequestHandler):
    server: Servidor
    protocol_version = "HTTP/1.1"
    server_version, sys_version = "eyeofgod", ""
    timeout = 60

    def do_GET(self) -> None:
        self._atender(self._leer)

    def do_POST(self) -> None:
        self._atender(self._mandar)

    def _atender(self, responder) -> None:
        politica = POLITICA
        try:
            # Con otro nombre en Host, es una página de fuera que ha hecho apuntar el suyo a este equipo.
            if self.headers.get_all("Host") != [self.server.sitio] or self.headers.get("Origin", self._origen) != self._origen:
                raise _Rechazo(403, "Aquí solo se entra desde la ventana del programa.")
            codigo, (tipo, cuerpo, politica) = 200, responder()
        except _Rechazo as e:
            codigo, tipo, cuerpo = e.codigo, *_json({"error": str(e)})
        except ErrorUso as e:
            codigo, tipo, cuerpo = 400, *_json({"error": _frase(str(e)), "campo": getattr(e, "campo", "")})
        except Exception:
            _registro.exception("fallo al atender %s", urlsplit(self.path).path)
            codigo, tipo, cuerpo = 500, *_json({"error": "Algo falló por dentro. Cierra el programa y vuelve a abrirlo; lo escaneado está guardado."})
        self.send_response(codigo)
        for nombre, valor in (("Content-Type", tipo), ("Content-Length", str(len(cuerpo))), ("Content-Security-Policy", politica), ("X-Content-Type-Options", "nosniff"),
                              ("Referrer-Policy", "no-referrer"), ("Cache-Control", "no-store"), ("Cross-Origin-Resource-Policy", "same-origin"), *([("Connection", "close")] if codigo != 200 else [])):
            self.send_header(nombre, valor)
        self.end_headers()
        self.wfile.write(cuerpo)

    @property
    def _origen(self) -> str:
        return f"http://{self.server.sitio}"

    def _leer(self) -> tuple[str, bytes, str]:
        ruta = urlsplit(self.path)
        if ruta.path in ESTATICOS:
            fichero, tipo = ESTATICOS[ruta.path]
            cuerpo = _CACHE_ESTATICOS.get(ruta.path)
            if cuerpo is None:
                cuerpo = _PAQUETE.joinpath(fichero).read_bytes() + (PALETAS if ruta.path == "/tema.css" else b"")
                _CACHE_ESTATICOS[ruta.path] = cuerpo
            return tipo, cuerpo, POLITICA
        if ruta.path.startswith("/informe/"):
            return _HTML, self.server.informe_de(ruta.path).encode("utf-8", "replace"), POLITICA_INFORME
        if ruta.path.startswith("/grafo/"):
            return _HTML, self.server.grafo_de(ruta.path).encode("utf-8", "replace"), POLITICA_INFORME
        return *_json(self._orden(self.server.LEER, ruta.path)(self.server, parse_qs(ruta.query))), POLITICA

    def _mandar(self) -> tuple[str, bytes, str]:
        orden = self._orden(self.server.MANDAR, self.path)
        if self.headers.get("Origin") != self._origen:
            raise _Rechazo(403, "Falta decir desde dónde se pide.")
        if self.headers.get_content_type() != "application/json":
            raise _Rechazo(415, "Las órdenes van en JSON.")
        largo = self.headers.get("Content-Length", "")
        limite = 1024 * 1024 if self.path == "/api/importar" else MAXIMO_CUERPO
        if not largo.isdecimal() or int(largo) > limite:
            raise _Rechazo(413, "Es demasiado largo.")
        try:
            datos = json.loads(self.rfile.read(int(largo)))
        except (ValueError, RecursionError):
            datos = None
        if not isinstance(datos, dict):
            raise _Rechazo(400, "Esa orden no se entiende.")
        return *_json(orden(self.server, datos)), POLITICA

    def _orden(self, ordenes: dict, ruta: str):
        nombre = ruta.removeprefix("/api/")
        if not ruta.startswith("/api/") or nombre not in ordenes:
            raise _Rechazo(404, "Aquí no hay nada.")
        if not hmac.compare_digest(self.headers.get("X-Clave", "").encode("utf-8", "replace"), self.server.clave.encode()):
            raise _Rechazo(403, "Falta la clave de esta sesión: abre el programa otra vez.")
        self.server.ultima_orden = time.monotonic()
        return ordenes[nombre]

    def log_message(self, *_) -> None:
        """Nada de lo que se mira aquí tiene que quedar escrito en otro sitio."""


def _elegido(como: gustos.Gustos) -> dict:
    return {"gustos": asdict(como), "mira": como.mira}


def _json(datos: dict) -> tuple[str, bytes]:
    return "application/json; charset=utf-8", json.dumps(datos, ensure_ascii=False).encode("utf-8", "replace")


def _frase(texto: str) -> str:
    return texto[:1].upper() + texto[1:] + ("" if texto.endswith((".", "?", "!")) else ".")
