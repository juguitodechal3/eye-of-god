"""Cliente DNS mínimo: UDP con reintento por TCP, transferencia de zona y detección de comodines."""

from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
import threading
from collections.abc import Callable, Hashable
from concurrent.futures import Future
from dataclasses import dataclass, field
from pathlib import Path

from .alcance import es_ip
from .ritmo import Ritmo

CODIGOS = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28,
           "OPT": 41, "AXFR": 252, "CAA": 257}
_TIPOS = {codigo: tipo for tipo, codigo in CODIGOS.items()}
NOERROR, SERVFAIL, NXDOMAIN, REFUSED = 0, 2, 3, 5
SERVIDORES_PUBLICOS = ["1.1.1.1", "8.8.8.8"]
MAXIMO_AXFR = 20_000


class ErrorDNS(Exception):
    """No se obtuvo una respuesta válida. No significa que el nombre no exista."""


@dataclass(frozen=True)
class Registro:
    nombre: str
    tipo: str
    ttl: int
    valor: str


@dataclass
class RespuestaDNS:
    rcode: int = NOERROR
    registros: list[Registro] = field(default_factory=list)
    truncada: bool = False
    ident: int = 0

    @property
    def inexistente(self) -> bool:
        return self.rcode == NXDOMAIN

    @property
    def concluyente(self) -> bool:
        """El servidor supo contestar, aunque sea que no hay nada. SERVFAIL y REFUSED no dicen eso."""
        return self.rcode in (NOERROR, NXDOMAIN)

    def valores(self, tipo: str) -> list[str]:
        return [r.valor for r in self.registros if r.tipo == tipo]


# ---- formato de paquete ----------------------------------------------------

def _codificar_nombre(nombre: str) -> bytes:
    salida = b""
    for etiqueta in nombre.rstrip(".").split("."):
        bruto = etiqueta.encode("ascii", "strict") if etiqueta.isascii() else etiqueta.encode("idna")
        if not 0 < len(bruto) < 64:
            raise ErrorDNS(f"nombre no válido: {nombre!r}")
        salida += bytes([len(bruto)]) + bruto
    return salida + b"\0"


def construir(nombre: str, tipo: str, ident: int, edns: bool = True) -> bytes:
    cabecera = struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, int(edns))
    pregunta = _codificar_nombre(nombre) + struct.pack(">HH", CODIGOS[tipo], 1)
    opt = b"\0" + struct.pack(">HHIH", CODIGOS["OPT"], 1232, 0, 0) if edns else b""
    return cabecera + pregunta + opt


def _leer_nombre(p: bytes, i: int) -> tuple[str, int]:
    etiquetas, fin, saltos = [], None, 0
    while True:
        largo = p[i]
        if largo & 0xC0 == 0xC0:
            destino = struct.unpack_from(">H", p, i)[0] & 0x3FFF
            fin = i + 2 if fin is None else fin
            saltos += 1
            if saltos > 32:
                raise ErrorDNS("bucle de compresión")
            i = destino
        elif largo & 0xC0:
            raise ErrorDNS("etiqueta desconocida")
        elif largo == 0:
            return ".".join(etiquetas).lower() or ".", (i + 1 if fin is None else fin)
        else:
            bruto = p[i + 1:i + 1 + largo]
            if len(bruto) != largo:
                raise ErrorDNS("paquete cortado")
            etiquetas.append(bruto.decode("ascii", "backslashreplace"))
            i += 1 + largo


def _leer_valor(p: bytes, i: int, largo: int, tipo: str) -> str:
    datos = p[i:i + largo]
    if tipo in ("A", "AAAA"):
        return str(ipaddress.ip_address(datos))
    if tipo in ("NS", "CNAME", "PTR"):
        return _leer_nombre(p, i)[0]
    if tipo == "MX":
        return f"{struct.unpack_from('>H', p, i)[0]} {_leer_nombre(p, i + 2)[0]}"
    if tipo == "SOA":
        primario, j = _leer_nombre(p, i)
        contacto, j = _leer_nombre(p, j)
        return " ".join([primario, contacto, *map(str, struct.unpack_from(">5I", p, j))])
    if tipo == "TXT":
        trozos, j = [], 0
        while j < largo:
            trozos.append(datos[j + 1:j + 1 + datos[j]])
            j += 1 + datos[j]
        return b"".join(trozos).decode("utf-8", "replace")
    if tipo == "CAA":
        corte = 2 + datos[1]
        return f'{datos[0]} {datos[2:corte].decode("ascii", "replace")} "{datos[corte:].decode("utf-8", "replace")}"'
    return datos.hex()


def interpretar(paquete: bytes) -> RespuestaDNS:
    try:
        ident, marcas, preguntas, respuestas, _, _ = struct.unpack_from(">HHHHHH", paquete)
        i = 12
        for _ in range(preguntas):
            _, i = _leer_nombre(paquete, i)
            i += 4
        if i > len(paquete):
            raise ErrorDNS("paquete cortado")
        registros = []
        for _ in range(respuestas):
            nombre, i = _leer_nombre(paquete, i)
            codigo, _, ttl, largo = struct.unpack_from(">HHIH", paquete, i)
            i += 10
            if i + largo > len(paquete):
                raise ErrorDNS("paquete cortado")
            tipo = _TIPOS.get(codigo, str(codigo))
            registros.append(Registro(nombre, tipo, ttl, _leer_valor(paquete, i, largo, tipo)))
            i += largo
        return RespuestaDNS(marcas & 0xF, registros, bool(marcas & 0x0200), ident)
    except (struct.error, IndexError, ValueError) as e:
        raise ErrorDNS(f"respuesta malformada: {e}") from e


def leer_pregunta(paquete: bytes) -> tuple[str, str]:
    """Nombre y tipo que pide una consulta."""
    try:
        nombre, i = _leer_nombre(paquete, 12)
        codigo = struct.unpack_from(">H", paquete, i)[0]
    except (struct.error, IndexError) as e:
        raise ErrorDNS(f"consulta malformada: {e}") from e
    return nombre, _TIPOS.get(codigo, str(codigo))


def responder(consulta: bytes, ips: list[str], existe: bool) -> bytes:
    """Respuesta a una consulta con estas direcciones, que han de ser del tipo que pide."""
    _, i = _leer_nombre(consulta, 12)
    respuesta = consulta[:2] + struct.pack(">HHHHH", 0x8180 | (NOERROR if existe else NXDOMAIN), 1, len(ips), 0, 0) + consulta[12:i + 4]
    for ip in ips:
        datos = ipaddress.ip_address(ip).packed
        respuesta += struct.pack(">HHHIH", 0xC00C, CODIGOS["A" if len(datos) == 4 else "AAAA"], 1, 60, len(datos)) + datos  # 0xC00C: el nombre de la pregunta
    return respuesta


# ---- resolución ------------------------------------------------------------

def servidores_del_sistema() -> list[str]:
    try:
        lineas = Path("/etc/resolv.conf").read_text(errors="replace").splitlines()
    except OSError:
        return SERVIDORES_PUBLICOS
    encontrados = [l.split()[1].split("%")[0] for l in lineas if l.strip().startswith("nameserver") and len(l.split()) > 1]
    return encontrados or SERVIDORES_PUBLICOS


def hosts_del_sistema() -> dict[str, list[str]]:
    tabla: dict[str, list[str]] = {}
    try:
        lineas = Path("/etc/hosts").read_text(errors="replace").splitlines()
    except OSError:
        return tabla
    for linea in lineas:
        ip, *nombres = linea.split("#", 1)[0].split() or [""]
        for nombre in nombres:
            tabla.setdefault(nombre.lower().rstrip("."), []).append(ip)
    return tabla


def leer_servidor(texto: str) -> tuple[str, int]:
    """«1.1.1.1», «1.1.1.1:5353» o «[2606:4700::1111]:53»."""
    if texto.startswith("["):
        ip, _, puerto = texto[1:].partition("]")
        puerto = puerto.lstrip(":")
    elif texto.count(":") == 1:
        ip, puerto = texto.split(":")
    else:
        ip, puerto = texto, ""
    puerto = puerto or "53"
    if not es_ip(ip) or not puerto.isdecimal() or not 0 < int(puerto) < 65536:
        raise ValueError(f"«{texto}» no es la dirección IP de un servidor DNS")
    return ip, int(puerto)


def _recibir(conexion: socket.socket, n: int) -> bytes:
    datos = b""
    while len(datos) < n:
        trozo = conexion.recv(n - len(datos))
        if not trozo:
            raise ErrorDNS("conexión cerrada")
        datos += trozo
    return datos


class Resolutor:
    def __init__(self, servidores: list[str] | None = None, tiempo: float = 2.5, intentos: int = 3,
                 ritmo: float = 200, hosts: dict[str, list[str]] | None = None,
                 cancelado: threading.Event | None = None, situar: Callable[[str], str] = lambda _: ""):
        self.servidores = [leer_servidor(s) for s in (servidores or servidores_del_sistema())]
        self.tiempo = tiempo
        self.intentos = max(intentos, len(self.servidores)) if intentos > 1 else intentos
        self.hosts = hosts_del_sistema() if hosts is None else hosts
        self._situar = situar  # IP de los nombres que el DNS no conoce
        self._ritmo = Ritmo(ritmo, cancelado=cancelado)
        self._sabido: dict[Hashable, object] = {}
        self._preguntando: dict[Hashable, Future] = {}
        self._cerrojo = threading.Lock()

    def _una_vez(self, clave: Hashable, averiguar: Callable[[], object]):
        """Lo ya sabido no se repite. Y si varios hilos quieren lo mismo a la vez, pregunta uno y los demás esperan su respuesta, o su fallo."""
        with self._cerrojo:
            if clave in self._sabido:
                return self._sabido[clave]
            encargo = self._preguntando.get(clave)
            if es_mio := encargo is None:
                encargo = self._preguntando[clave] = Future()
        if es_mio:
            try:
                valor = averiguar()
                with self._cerrojo:
                    self._sabido[clave] = valor
                encargo.set_result(valor)
            except BaseException as e:  # también si se cancela: nadie puede quedarse esperando
                encargo.set_exception(e)
            with self._cerrojo:
                del self._preguntando[clave]
        return encargo.result()

    def consultar(self, nombre: str, tipo: str = "A") -> RespuestaDNS:
        clave = (nombre.rstrip(".").lower(), tipo)
        return self._una_vez(clave, lambda: self._insistir(*clave))

    def _insistir(self, nombre: str, tipo: str) -> RespuestaDNS:
        fallo: Exception = ErrorDNS("sin servidores")
        ultima: RespuestaDNS | None = None
        for intento in range(self.intentos):
            servidor = self.servidores[intento % len(self.servidores)]
            self._ritmo.esperar()
            try:
                respuesta = self._preguntar(servidor, nombre, tipo)
            except (OSError, ErrorDNS) as e:
                fallo = e
                continue
            if respuesta.concluyente:
                return respuesta
            ultima = respuesta  # SERVFAIL o REFUSED: quizá otro servidor sepa más
        if ultima is not None:
            return ultima
        raise ErrorDNS(f"{nombre} ({tipo}): {fallo or 'sin respuesta'}")

    def _preguntar(self, servidor: tuple[str, int], nombre: str, tipo: str) -> RespuestaDNS:
        ident = secrets.randbelow(65536)
        paquete = construir(nombre, tipo, ident)
        familia = socket.AF_INET6 if ":" in servidor[0] else socket.AF_INET
        with socket.socket(familia, socket.SOCK_DGRAM) as udp:
            udp.settimeout(self.tiempo)
            udp.connect(servidor)
            udp.send(paquete)
            respuesta = interpretar(udp.recv(4096))
        if respuesta.ident != ident:
            raise ErrorDNS("identificador ajeno")
        if respuesta.truncada:
            with socket.create_connection(servidor, self.tiempo) as tcp:
                tcp.sendall(struct.pack(">H", len(paquete)) + paquete)
                largo = struct.unpack(">H", _recibir(tcp, 2))[0]
                respuesta = interpretar(_recibir(tcp, largo))
        return respuesta

    def sabidas(self, nombre: str) -> list[str]:
        """Direcciones que no hace falta preguntar al DNS: las de /etc/hosts y las de nombres que anuncia una IP del alcance."""
        return self.hosts.get(nombre) or [ip for ip in (self._situar(nombre),) if ip]

    def ips(self, nombre: str) -> list[str]:
        """Direcciones IPv4 y, si no hay, IPv6."""
        nombre = nombre.rstrip(".").lower()
        if sabidas := self.sabidas(nombre):
            return sabidas
        respuesta = self.consultar(nombre)
        if respuesta.valores("A") or respuesta.inexistente:
            return respuesta.valores("A")
        return self.consultar(nombre, "AAAA").valores("AAAA")

    def comodin(self, zona: str) -> set[str]:
        """Valores que devuelve la zona para nombres inventados; vacío si no hay comodín."""
        def probar() -> set[str]:
            respuestas = [self.consultar(f"ojo-{secrets.token_hex(6)}.{zona}") for _ in range(3)]
            return {valor for r in respuestas for valor in (*r.valores("A"), *r.valores("CNAME"))}
        return self._una_vez(zona, probar)

    def transferencia(self, zona: str, ip: str, puerto: int = 53) -> list[Registro]:
        """Intenta un AXFR. Devuelve [] si el servidor lo rechaza, que es lo correcto."""
        registros: list[Registro] = []
        try:
            with socket.create_connection((ip, puerto), self.tiempo) as tcp:
                paquete = construir(zona, "AXFR", secrets.randbelow(65536), edns=False)
                tcp.sendall(struct.pack(">H", len(paquete)) + paquete)
                while len(registros) < MAXIMO_AXFR:
                    largo = struct.unpack(">H", _recibir(tcp, 2))[0]
                    respuesta = interpretar(_recibir(tcp, largo))
                    if respuesta.rcode != NOERROR or not respuesta.registros:
                        break
                    registros += respuesta.registros
                    if len(registros) > 1 and registros[-1].tipo == "SOA":
                        break
        except (OSError, ErrorDNS):
            pass
        return registros if len(registros) > 1 else []
