"""Cliente HTTP que no puede salirse del alcance.

Resuelve el nombre, comprueba la IP y se conecta a esa misma IP, así que ni una
redirección ni un cambio de DNS pueden desviar una petición a otro sitio.
"""

from __future__ import annotations

import codecs
import contextvars
import http.client
import ipaddress
import re
import socket
import ssl
import threading
import time
import warnings
import zlib
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import cached_property
from urllib.parse import quote, urldefrag, urljoin, urlsplit

from . import __version__
from .alcance import Alcance, es_ip, normalizar_host
from .barrido import Resultado, barrer
from .dns import ErrorDNS, Resolutor
from .ritmo import Cancelado, Ritmo
from .sesion import Sesion, unir
from .tls import ErrorCertificado, leer_certificado

AGENTE = f"Mozilla/5.0 (compatible; EyeOfGod/{__version__})"
LIMITE_CUERPO = 2_000_000
MAX_SALTOS = 5
MAX_FALLOS = 6
MAX_ESPERA_429 = 60
REINTENTOS_429 = 2
CONEXIONES_LIBRES = 8
REDIRECCIONES = (301, 302, 303, 307, 308)
# Direcciones de documentación (RFC 5737 y 3849), que no son de nadie: si ahí se abre un puerto, lo abre la propia red.
NADIE = {4: "192.0.2.1", 6: "2001:db8::1"}

_PROBLEMAS_CERTIFICADO = {10: "caducado", 18: "autofirmado", 19: "autofirmado", 20: "cadena incompleta",
                          21: "cadena incompleta", 62: "nombre no coincide", 64: "nombre no coincide"}


class ErrorPeticion(Exception):
    """La petición no se hizo o no obtuvo respuesta."""


class FueraDeAlcance(ErrorPeticion):
    pass


class ErrorRed(ErrorPeticion):
    def __init__(self, motivo: str, detalle: str = ""):
        super().__init__(f"{motivo}: {detalle}" if detalle else motivo)
        self.motivo = motivo


class HostCaido(ErrorRed):
    def __init__(self, host: str):
        super().__init__("caido", f"{host} dejó de responder; no insisto")


_DE_PEGA = {"punycode", "idna", "undefined"}  # Python los tiene, pero no son de páginas: con el primero una página grande tarda minutos


@dataclass
class Respuesta:
    metodo: str
    url: str
    estado: int
    cabeceras: list[tuple[str, str]] = field(default_factory=list)
    cuerpo: bytes = b""
    ip: str = ""
    ms: int = 0
    truncado: bool = False
    certificado: dict | None = None
    version_tls: str = ""
    historia: list[str] = field(default_factory=list)
    fuera: str = ""  # redirección que no se siguió: sale del alcance o no contesta

    def cabecera(self, nombre: str, defecto: str = "") -> str:
        return next((v for k, v in self.cabeceras if k.lower() == nombre.lower()), defecto)

    def todas(self, nombre: str) -> list[str]:
        return [v for k, v in self.cabeceras if k.lower() == nombre.lower()]

    @property
    def tipo(self) -> str:
        return self.cabecera("content-type").split(";", 1)[0].strip().lower()

    @property
    def es_html(self) -> bool:
        return "html" in self.tipo or (not self.tipo and b"<html" in self.cuerpo[:2000].lower())

    @property
    def destino(self) -> str:
        lugar = self.cabecera("location").strip()
        try:
            return urldefrag(urljoin(self.url, lugar)).url if lugar else ""
        except ValueError:
            return ""

    @cached_property
    def texto(self) -> str:
        juego = re.search(r"charset=[\"']?([\w-]+)", self.cabecera("content-type"), re.I)
        try:
            nombre = codecs.lookup(juego[1]).name if juego else "utf-8"
            return self.cuerpo.decode("utf-8" if nombre in _DE_PEGA else nombre, "replace")
        except (LookupError, ValueError):
            return self.cuerpo.decode("utf-8", "replace")


class _Conexion(http.client.HTTPConnection):
    """Conexión a una IP ya comprobada, con SNI y cabecera Host del nombre original."""

    def __init__(self, host: str, puerto: int, ip: str, contexto: ssl.SSLContext | None,
                 proxy: tuple[str, int] | None, tiempo: float, tunel: str = ""):
        super().__init__(host, puerto, timeout=tiempo)
        self.ip, self.contexto, self.proxy, self.tunel = ip, contexto, proxy, tunel

    def connect(self) -> None:
        self.sock = socket.create_connection(self.proxy or (self.ip, self.port), self.timeout)
        try:
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if self.proxy and self.tunel:
                self._abrir_tunel()
            if self.contexto:
                self.sock = self.contexto.wrap_socket(self.sock, server_hostname=self.host)
        except BaseException:
            self.close()
            raise

    def _abrir_tunel(self) -> None:
        destino = f"{self.tunel}:{self.port}"
        self.sock.sendall(f"CONNECT {destino} HTTP/1.1\r\nHost: {destino}\r\n\r\n".encode())
        respuesta = bytearray()
        while not respuesta.endswith(b"\r\n\r\n") and len(respuesta) < 16_384:
            quedan = 16_384 - len(respuesta)
            try:
                trozo = self.sock.recv(min(4096, quedan), socket.MSG_PEEK)
            except (AttributeError, OSError, TypeError):
                byte = self.sock.recv(1)
                if not byte:
                    break
                respuesta.extend(byte)
                continue
            if not trozo:
                break
            cola = bytes(respuesta[-3:])
            buscar = cola + trozo
            fin = buscar.find(b"\r\n\r\n")
            por_leer = len(trozo) if fin < 0 else fin + 4 - len(cola)
            leido = bytearray()
            while len(leido) < por_leer:
                pedazo = self.sock.recv(por_leer - len(leido))
                if not pedazo:
                    break
                leido.extend(pedazo)
            respuesta.extend(leido)
            if len(leido) < por_leer or fin >= 0:
                break
        if not re.match(rb"HTTP/1\.[01] 2\d\d", respuesta):
            raise http.client.HTTPException(f"el proxy rechazó el túnel: {bytes(respuesta[:60])!r}")


def _contexto_permisivo() -> ssl.SSLContext:
    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    contexto.check_hostname = False
    contexto.verify_mode = ssl.CERT_NONE
    contexto.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    contexto.set_ciphers("ALL:@SECLEVEL=0")
    contexto.set_alpn_protocols(["http/1.1"])
    contexto.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
    return contexto


def _contexto_obsoleto() -> ssl.SSLContext:
    contexto = _contexto_permisivo()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        contexto.maximum_version = ssl.TLSVersion.TLSv1_1
    return contexto


def _descomprimir(cuerpo: bytes, codificacion: str, limite: int) -> bytes:
    ventanas = {"gzip": (31,), "x-gzip": (31,), "deflate": (15, -15)}.get(codificacion.strip().lower(), ())
    for ventana in ventanas:
        try:
            return zlib.decompressobj(ventana).decompress(cuerpo, limite + 1)
        except zlib.error:
            continue
    return cuerpo


def _escapar(objetivo: str) -> str:
    """Codifica solo lo que HTTP no admite; lo demás viaja tal cual se escribió."""
    return quote(objetivo, safe="%/:=&?~#+!$,;'@()*[]{}|\\^`<>\"-._")


def escapar_url(url: str) -> str:
    """Escapa ruta y consulta sin tocar el host, que puede ser internacional."""
    *cabeza, resto = url.split("/", 3) if url.count("/") >= 3 else (url, "")
    return "/".join([*cabeza, _escapar(resto)]) if resto or url.endswith("/") else url


def leer_proxy(texto: str) -> tuple[str, int]:
    partes = urlsplit(texto)
    if partes.scheme != "http" or not partes.hostname or partes.username:
        raise ValueError("el proxy debe ser http://host:puerto, sin usuario")
    return partes.hostname, partes.port or 8080


class Cliente:
    def __init__(self, alcance: Alcance, resolutor: Resolutor, ritmo_host: float = 10, ritmo_total: float = 60,
                 tiempo: float = 8, plazo: float = 25, cabeceras: dict[str, str] | None = None,
                 proxy: str = "", cancelado: threading.Event | None = None, registrar=None):
        self.alcance, self.resolutor = alcance, resolutor
        self.ritmo = Ritmo(ritmo_host, ritmo_total, cancelado)
        self.ritmo_tcp = Ritmo(ritmo_host * 10, ritmo_total * 10, cancelado)
        self.tiempo, self.plazo = tiempo, plazo
        self.cancelado = cancelado or threading.Event()
        self.cabeceras = {"User-Agent": AGENTE, "Accept": "*/*", "Accept-Encoding": "gzip", **(cabeceras or {})}
        self.registrar = registrar or (lambda *_: None)
        self.peticiones = 0
        self.frenadas: dict[str, int] = {}  # respuestas 429 por host
        self.proxy = leer_proxy(proxy) if proxy else None
        self._permisivo, self._obsoleto = _contexto_permisivo(), _contexto_obsoleto()
        self._estricto = ssl.create_default_context()
        self._cerrojo = threading.Lock()
        self._libres: dict[tuple, list[_Conexion]] = {}
        self._fallos: dict[tuple, int] = {}
        self._sesion = contextvars.ContextVar(f"ojo_sesion_{id(self)}", default=None)

    @property
    def sesion(self) -> Sesion | None:
        return self._sesion.get()

    @sesion.setter
    def sesion(self, valor: Sesion | None) -> None:
        self._sesion.set(valor)

    def cerrar(self) -> None:
        with self._cerrojo:
            for conexiones in self._libres.values():
                for conexion in conexiones:
                    conexion.close()
            self._libres.clear()

    @contextmanager
    def como(self, sesion: Sesion | None) -> Iterator[None]:
        """Mientras dure en este hilo/contexto, todo se pide con esa cuenta (o con ninguna)."""
        token = self._sesion.set(sesion)
        try:
            yield
        finally:
            self._sesion.reset(token)

    # ---- peticiones --------------------------------------------------------

    def pedir(self, url: str, metodo: str = "GET", cabeceras: dict[str, str] | None = None, cuerpo: bytes | None = None,
              seguir: bool = False, limite: int = LIMITE_CUERPO) -> Respuesta:
        historia: list[str] = []
        previa: Respuesta | None = None
        while True:
            try:
                respuesta = self._con_paciencia(url, metodo, cabeceras, cuerpo, limite)
            except ErrorPeticion:
                if previa is None:
                    raise
                previa.fuera = url
                return previa
            respuesta.historia = historia
            siguiente = respuesta.destino if seguir and respuesta.estado in REDIRECCIONES else ""
            if not siguiente or len(historia) >= MAX_SALTOS:
                return respuesta
            if not self.alcance.permite_url(siguiente):
                respuesta.fuera = siguiente
                return respuesta
            historia = [*historia, url]
            url, previa = siguiente, respuesta

    def _con_paciencia(self, url, metodo, cabeceras, cuerpo, limite) -> Respuesta:
        for intento in range(REINTENTOS_429 + 1):
            respuesta = self._una(url, metodo, cabeceras, cuerpo, limite)
            espera = respuesta.cabecera("retry-after")
            if respuesta.estado != 429 and not (respuesta.estado == 503 and espera):
                break
            host = normalizar_host(urlsplit(url).hostname) or ""
            self.ritmo.frenar(self.servidor(host), min(int(espera) if espera.isdigit() else 2 ** (intento + 1), MAX_ESPERA_429))
            with self._cerrojo:
                self.frenadas[host] = self.frenadas.get(host, 0) + 1
        return respuesta

    def _una(self, url, metodo, extra, cuerpo, limite) -> Respuesta:
        if self.cancelado.is_set():
            raise Cancelado
        if not self.alcance.permite_url(escapar_url(url)):
            raise FueraDeAlcance(url)
        partes = urlsplit(url)
        host = normalizar_host(partes.hostname)
        puerto = partes.port or (443 if partes.scheme == "https" else 80)
        clave = (partes.scheme, host, puerto)
        with self._cerrojo:
            caido = self._fallos.get(clave, 0) >= MAX_FALLOS
        if caido:
            raise HostCaido(f"{host}:{puerto}")
        ips = self.direcciones(host, puerto)
        self.ritmo.esperar(self.servidor(host))

        autoridad = f"[{host}]" if ":" in host else host
        if partes.port:
            autoridad += f":{partes.port}"
        objetivo = _escapar((partes.path or "/") + (f"?{partes.query}" if partes.query else ""))
        if self.proxy and partes.scheme == "http" and not self.alcance.ip_de(host):
            objetivo = f"http://{autoridad}{objetivo}"
        cabeceras, sesion = {**self.cabeceras, **(extra or {})}, self.sesion
        if sesion is not None:
            cabeceras = unir(cabeceras, extra, sesion.cabeceras(url))
        cabeceras.setdefault("Host", autoridad)
        if cuerpo is not None:
            cabeceras["Content-Length"] = str(len(cuerpo))

        inicio = time.monotonic()
        with self._cerrojo:
            self.peticiones += 1
        try:
            respuesta = self._intercambio(clave, ips, metodo, objetivo, cabeceras, cuerpo, limite)
        except (OSError, http.client.HTTPException, ValueError) as e:
            with self._cerrojo:
                self._fallos[clave] = self._fallos.get(clave, 0) + 1
            error = ErrorRed(_motivo(e), str(e))
            self.registrar(metodo, url, error.motivo)
            raise error from e
        with self._cerrojo:
            self._fallos[clave] = 0
        respuesta.url, respuesta.ms = url, int((time.monotonic() - inicio) * 1000)
        if sesion is not None:
            sesion.aprender(respuesta)
        self.registrar(metodo, url, respuesta.estado)
        return respuesta

    def apuntar(self, metodo: str, url: str, resultado) -> None:
        """Una petición que ha hecho otro por aquí."""
        with self._cerrojo:
            self.peticiones += 1
        self.registrar(metodo, url, resultado)

    def servidor(self, host: str) -> str:
        """Quién soporta la petición: todos los nombres que viven en una IP del alcance comparten su ritmo."""
        return self.alcance.ip_de(host) or host

    def direcciones(self, host: str, puerto: int) -> list[str]:
        """IPs del host a las que está permitido conectarse por ese puerto."""
        try:
            ips = [host] if es_ip(host) else self.resolutor.ips(host)
        except ErrorDNS as e:
            raise ErrorRed("dns", str(e)) from e
        if not ips:
            raise ErrorRed("dns", f"{host} no resuelve")
        permitidas = [ip for ip in ips if self.alcance.permite_ip(ip, puerto)]
        if not permitidas:
            raise FueraDeAlcance(f"{host} resuelve a {ips[0]}, una IP interna o excluida")
        return permitidas

    def _intercambio(self, clave, ips, metodo, objetivo, cabeceras, cuerpo, limite) -> Respuesta:
        while True:
            conexion, reutilizada = self._tomar(clave, ips)
            try:
                conexion.putrequest(metodo, objetivo, skip_host=True, skip_accept_encoding=True)
                for nombre, valor in cabeceras.items():
                    conexion.putheader(nombre, valor)
                conexion.endheaders(cuerpo)
                bruta = conexion.getresponse()
            except (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError):
                conexion.close()
                if reutilizada:
                    continue  # el servidor había cerrado la conexión ociosa
                raise
            except BaseException:
                conexion.close()
                raise
            break
        respuesta = Respuesta(metodo, "", bruta.status, bruta.getheaders(), ip=conexion.ip)
        if isinstance(conexion.sock, ssl.SSLSocket):
            respuesta.version_tls = conexion.sock.version() or ""
            respuesta.certificado = _certificado(conexion.sock)
        recibido, completo = self._leer(bruta, limite)
        respuesta.cuerpo = _descomprimir(recibido, respuesta.cabecera("content-encoding"), limite)
        respuesta.truncado = not completo or len(respuesta.cuerpo) > limite
        respuesta.cuerpo = respuesta.cuerpo[:limite]
        if completo and not bruta.will_close and cabeceras.get("Connection") != "close":
            self._devolver(clave, conexion)
        else:
            conexion.close()
        return respuesta

    def _leer(self, bruta: http.client.HTTPResponse, limite: int) -> tuple[bytes, bool]:
        """Lee hasta el límite, el plazo o un corte. Devuelve (datos, si llegó al final)."""
        final, datos = time.monotonic() + self.plazo, bytearray()  # con `bytes`, cada trozo copiaría de nuevo todo lo anterior
        try:
            while len(datos) <= limite and time.monotonic() < final:
                trozo = bruta.read1(min(65_536, limite + 1 - len(datos)))
                if not trozo:
                    return bytes(datos), True
                datos += trozo
        except (OSError, http.client.HTTPException):
            pass  # lo recibido hasta aquí ya es una respuesta útil
        return bytes(datos), False

    # ---- conexiones --------------------------------------------------------

    def _tomar(self, clave: tuple, ips: list[str]) -> tuple[_Conexion, bool]:
        with self._cerrojo:
            libres = self._libres.get(clave)
            if libres:
                return libres.pop(), True
        esquema, host, puerto = clave
        return self._conectar(host, puerto, ips, self._permisivo if esquema == "https" else None, tunel=esquema == "https"), False

    def _devolver(self, clave: tuple, conexion: _Conexion) -> None:
        with self._cerrojo:
            libres = self._libres.setdefault(clave, [])
            if len(libres) < CONEXIONES_LIBRES:
                libres.append(conexion)
                return
        conexion.close()

    def _conectar(self, host: str, puerto: int, ips: list[str], contexto: ssl.SSLContext | None, tunel: bool = True) -> _Conexion:
        """`tunel`: si hay proxy, que solo transporte. A un nombre que él no sabría resolver se llega siempre así, por su IP."""
        ip_propia = self.alcance.ip_de(host)
        fallo: Exception | None = None
        for ip in ips[:2]:
            conexion = _Conexion(host, puerto, ip, contexto, self.proxy, self.tiempo, tunel=ip_propia or (host if tunel else ""))
            try:
                conexion.connect()
                return conexion
            except OSError as e:
                fallo = e
        raise fallo or OSError("sin direcciones")

    def tubo(self, host: str, puerto: int, ips: list[str]) -> socket.socket:
        """Conexión en bruto a unas IP ya comprobadas, para otro programa. Sale por el proxy del usuario, si lo hay."""
        try:
            return self._conectar(host, puerto, ips, None).sock
        except http.client.HTTPException as e:
            raise OSError(str(e)) from e

    def cifrar(self, conexion: socket.socket, nombre: str) -> ssl.SSLSocket:
        """Pone TLS en una conexión ya abierta, sin exigir un certificado válido."""
        return self._permisivo.wrap_socket(conexion, server_hostname=nombre or None)

    def tcp(self, host: str, puerto: int, ip: str = "", tiempo: float = 1.5) -> socket.socket:
        """Conexión TCP directa (no pasa por el proxy) con las mismas comprobaciones de alcance. También sirve para NADIE."""
        if self.cancelado.is_set():
            raise Cancelado
        if host in NADIE.values():
            ips = [host]
        elif self.alcance.permite(host, puerto):
            ips = self.direcciones(host, puerto)
        else:
            raise FueraDeAlcance(f"{host}:{puerto}")
        if ip and ip not in ips:
            raise FueraDeAlcance(f"{ip} no es una dirección permitida de {host}")
        self.ritmo_tcp.esperar(ip or ips[0])
        try:
            return socket.create_connection((ip or ips[0], puerto), tiempo)
        except OSError as e:
            raise ErrorRed(_motivo(e), str(e)) from e

    def barrer(self, hosts: list[str], ip: str, puertos: Iterable[int], al_avanzar: Callable[[int], None] = lambda hechos: None) -> Resultado:
        """Como `tcp`, para miles de puertos de una IP a la que se llega por cualquiera de esos nombres."""
        permitidos = (p for p in puertos if self.alcance.permite_ip(ip, p) and any(self.alcance.permite(h, p) for h in hosts))
        return barrer(ip, permitidos, self.ritmo_tcp, self.cancelado, al_avanzar=al_avanzar)

    def udp(self, host: str, puerto: int, ip: str, envios: Iterable[bytes], espera: float) -> Iterator[bytes]:
        """Manda esos datagramas y va dando lo que conteste esa IP, sea desde el puerto que sea. Tampoco pasa por el proxy."""
        if not self.alcance.permite(host, puerto) or ip not in self.direcciones(host, puerto):
            raise FueraDeAlcance(f"{host}:{puerto}")
        esperada = ipaddress.ip_address(ip)
        with socket.socket(socket.AF_INET6 if esperada.version == 6 else socket.AF_INET, socket.SOCK_DGRAM) as enchufe:
            try:
                for envio in envios:
                    self.ritmo_tcp.esperar(ip)
                    enchufe.sendto(envio, (ip, puerto))
                limite = time.monotonic() + espera
                while (queda := limite - time.monotonic()) > 0:
                    if self.cancelado.is_set():
                        raise Cancelado
                    enchufe.settimeout(min(queda, 0.2))
                    try:
                        datos, quien = enchufe.recvfrom(65_535)
                    except TimeoutError:
                        continue
                    if ipaddress.ip_address(quien[0].partition("%")[0]) == esperada:
                        yield datos
            except OSError as e:
                raise ErrorRed(_motivo(e), str(e)) from e

    # ---- TLS ---------------------------------------------------------------

    def examinar_tls(self, host: str, puerto: int) -> dict[str, str]:
        """Dice si el certificado es válido y si el servidor acepta versiones obsoletas."""
        if not self.alcance.permite(host, puerto):
            raise FueraDeAlcance(f"{host}:{puerto}")
        ips = self.direcciones(host, puerto)
        resultado = {"problema": "", "obsoleta": ""}
        self.ritmo.esperar(self.servidor(host))
        try:
            self._conectar(host, puerto, ips, self._estricto).close()
        except ssl.SSLCertVerificationError as e:
            resultado["problema"] = _PROBLEMAS_CERTIFICADO.get(e.verify_code, e.verify_message)
        except OSError:
            pass  # no negocia con la configuración moderna; se verá al probar la antigua
        self.ritmo.esperar(self.servidor(host))
        try:
            conexion = self._conectar(host, puerto, ips, self._obsoleto)
            resultado["obsoleta"] = conexion.sock.version() or ""
            conexion.close()
        except OSError:
            pass  # rechaza TLS 1.0 y 1.1, como debe
        return resultado


def _certificado(zocalo: ssl.SSLSocket) -> dict | None:
    try:
        return leer_certificado(zocalo.getpeercert(binary_form=True) or b"")
    except (ErrorCertificado, ValueError):
        return None


def _motivo(e: Exception) -> str:
    if isinstance(e, TimeoutError):
        return "tiempo"
    if isinstance(e, ConnectionRefusedError):
        return "rechazada"
    if isinstance(e, ssl.SSLError):
        return "tls"
    if isinstance(e, (http.client.RemoteDisconnected, ConnectionError)):
        return "cortada"
    if isinstance(e, (http.client.HTTPException, ValueError)):
        return "protocolo"
    return "red"
