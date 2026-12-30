"""Servicios UDP. Un puerto UDP no dice si está abierto: solo cuenta si contesta en su idioma, y a cada uno se le habla en el suyo."""

from __future__ import annotations

import struct
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from ..dns import ErrorDNS, interpretar
from ..modelo import Hallazgo, limpiar, reloj
from ..motor import Contexto
from ..protocolos import ike, ldap, rpc, snmp
from ..red import ErrorPeticion

ESPERA = 1.5
HILOS = 120
COMUNIDADES = ("public", "private")  # con las que vienen de fábrica: no se prueban más
_DE_1900_A_1970 = 2_208_988_800
_GALLETAS = {ike.NORMAL: b"EyeOfGd1", ike.AGRESIVO: b"EyeOfGd2"}
_SESION = b"EyeOfGd3"


@dataclass(frozen=True)
class Pregunta:
    puerto: int
    servicio: str
    envio: tuple[bytes, ...]
    leer: Callable[[bytes], dict | None]  # lo que se entiende de una respuesta; nada, si no es de ese servicio


def mirar(ctx: Contexto, objetivos: dict[str, list[str]]) -> None:
    tareas = [(ip, host, p) for ip, hosts in objetivos.items() for p in PREGUNTAS if (host := next((h for h in hosts if ctx.alcance.permite(h, p.puerto)), ""))]
    for (ip, host, p), ficha in ctx.paralelo(lambda t: _preguntar(ctx, *t), tareas, HILOS, "servicios UDP"):
        if ficha is None:
            continue
        ficha = {k: limpiar(v, 300) if isinstance(v, str) else v for k, v in ficha.items()}
        ctx.estado.ips[ip].setdefault("udp", {})[str(p.puerto)] = {"servicio": p.servicio, "producto": "", "version": "", "saludo": ""} | ficha
        if h := _hallazgo(p.servicio, host, p.puerto, ficha):
            ctx.hallazgo(h)


def _preguntar(ctx: Contexto, ip: str, host: str, p: Pregunta) -> dict | None:
    ficha: dict = {}
    contestado = 0
    for _ in range(2):  # un datagrama se pierde sin avisar
        try:
            for datos in ctx.cliente.udp(host, p.puerto, ip, p.envio, ESPERA):
                if datos in p.envio:  # un eco no es una respuesta
                    continue
                try:
                    leido = p.leer(datos)
                except (ValueError, IndexError, struct.error, ErrorDNS):
                    continue
                if leido is not None:
                    contestado += 1
                    ficha |= {k: v for k, v in leido.items() if v}
                    if contestado == len(p.envio):
                        return ficha
        except ErrorPeticion:
            return None
        if contestado:
            return ficha
    return None


# ---- cómo se pregunta y qué se entiende -------------------------------------

def _snmp(datos: bytes) -> dict | None:
    version, comunidad, valores = snmp.leer_respuesta(datos)
    return {"version": f"v{version}" if version == 3 else "v2c", "comunidad": comunidad, "saludo": valores[0][1] if valores else ""}


def _dns(datos: bytes) -> dict | None:
    r = interpretar(datos)
    return {"version": next(iter(r.valores("TXT")), "")} if r.ident == 0x1D0D and datos[2] & 0x80 else None


def _ntp(datos: bytes) -> dict | None:
    if len(datos) < 48 or datos[0] & 7 != 4 or datos[24:32] != _NTP[40:48]:
        return None
    segundos = int.from_bytes(datos[40:44], "big") - _DE_1900_A_1970
    desfase = round(segundos - datetime.now(UTC).timestamp())
    return {"saludo": f"estrato {datos[1]}, {reloj(desfase)}", "desfase": desfase}


def _tftp(datos: bytes) -> dict | None:
    if datos[:2] not in (b"\0\3", b"\0\5"):
        return None
    return {"saludo": datos[4:].split(b"\0")[0].decode("latin-1") if datos[1] == 5 else ""}


def _netbios(datos: bytes) -> dict | None:
    if datos[:2] != _NETBIOS[:2] or not datos[2] & 0x80 or datos[46:48] != b"\0\x21":
        return None
    equipo = grupo = ""
    for i in range(datos[56]):
        nombre, tipo, marcas = struct.unpack_from(">15sBH", datos, 57 + 18 * i)
        if tipo == 0:
            texto = nombre.decode("latin-1").strip(" \0")
            equipo, grupo = (equipo, grupo or texto) if marcas & 0x8000 else (equipo or texto, grupo)
    return {"saludo": ", ".join(x for x in (f"equipo {equipo}" if equipo else "", f"grupo o dominio {grupo}" if grupo else "") if x), "equipo": equipo}


def _mdns(datos: bytes) -> dict | None:
    r = interpretar(datos)
    return {"saludo": ", ".join(sorted(set(r.valores("PTR"))))} if datos[2] & 0x80 and r.registros else None


def _cabecera(datos: bytes, *nombres: str) -> str:
    lineas = [l.partition(":") for l in datos.decode("latin-1").splitlines()]
    return next((valor.strip() for n in nombres for nombre, _, valor in lineas if nombre.strip().lower() == n), "")


def _ssdp(datos: bytes) -> dict | None:
    if not datos.startswith(b"HTTP/1.1 200") or not _cabecera(datos, "usn", "st"):
        return None
    return {"producto": _cabecera(datos, "server"), "saludo": _cabecera(datos, "location")}


def _sip(datos: bytes) -> dict | None:
    return {"producto": _cabecera(datos, "server", "user-agent"), "saludo": datos.split(b"\r\n")[0].decode("latin-1")} if datos.startswith(b"SIP/2.0 ") else None


def _ipmi(datos: bytes) -> dict | None:
    if datos[:4] != _IPMI[:4] or datos[19] != 0x38 or datos[20]:
        return None
    return {"version": "2.0" if datos[22] & 0x80 and datos[24] & 2 else "1.5", "saludo": "acepta entrar sin contraseña" if datos[22] & 1 else ""}


def _memcached(datos: bytes) -> dict | None:
    return {"version": datos[16:].split(b"\r")[0].decode("latin-1")} if datos[8:16] == b"VERSION " else None


def _cldap(datos: bytes) -> dict | None:
    fichas, _, _ = ldap.entradas(datos)
    if not fichas:
        return None
    servidor = {k.lower(): v[0] for k, v in fichas[0][1].items() if v}
    return {"equipo": servidor.get("dnshostname", ""), "dominio": ldap.dominio(servidor.get("defaultnamingcontext", "")),
            "saludo": servidor.get("dnshostname", "") or servidor.get("defaultnamingcontext", "")}


def _portmap(datos: bytes) -> dict | None:
    lista = rpc.programas(rpc.leer_respuesta(datos))
    return {"programas": [list(p) for p in lista], "saludo": ", ".join(sorted({rpc.NOMBRES.get(p[0], str(p[0])) for p in lista}))}


def _ike(datos: bytes) -> dict | None:
    modo, quien, resumen = ike.leer_respuesta(datos, tuple(_GALLETAS.values()))
    if modo != ike.AGRESIVO or not resumen:
        return {}
    return {"agresivo": True, "identidad": quien, "saludo": f"modo agresivo, se presenta como {quien}" if quien else "modo agresivo"}


def _mssql(datos: bytes) -> dict | None:
    if datos[:1] != b"\5" or not datos[3:].startswith(b"ServerName;"):
        return None
    ficha = datos[3:].decode("latin-1").split(";;")[0].split(";")
    ficha = dict(zip(ficha[::2], ficha[1::2]))
    donde = f" en el puerto {ficha['tcp']}" if ficha.get("tcp") else ""
    return {"version": ficha.get("Version", ""), "equipo": ficha.get("ServerName", ""), "saludo": f"{ficha.get('ServerName', '')}\\{ficha.get('InstanceName', '')}{donde}"}


def _coap(datos: bytes) -> dict | None:
    if datos[2:4] != _COAP[2:4] or datos[0] & 0xF0 != 0x60 or datos[1] >> 5 not in (2, 4, 5):
        return None
    return {"saludo": datos.partition(b"\xff")[2].decode("utf-8", "replace")}


def _openvpn(datos: bytes) -> dict | None:
    return {} if datos[0] >> 3 == 8 and _SESION in datos[9:] else None


_NTP = b"\x23" + bytes(39) + b"EyeOfGod"
_NETBIOS = b"\x1d\x0d" + b"\0\0\0\1\0\0\0\0\0\0" + b"\x20CK" + b"A" * 30 + b"\0\0\x21\0\1"
_IPMI = bytes.fromhex("0600ff07000000000000000000092018c88100388e04b5")
_COAP = b"\x40\x01\x1d\x0d\xbb.well-known\x04core"
PREGUNTAS = [
    Pregunta(53, "dns", (b"\x1d\x0d\0\0\0\1\0\0\0\0\0\0\7version\4bind\0\0\x10\0\3",), _dns),
    Pregunta(69, "tftp", (b"\0\1eye-of-god-no-existe\0octet\0",), _tftp),
    Pregunta(111, "rpcbind", (rpc.llamar(rpc.PORTMAP, 2, 4),), _portmap),
    Pregunta(123, "ntp", (_NTP,), _ntp),
    Pregunta(137, "netbios", (_NETBIOS,), _netbios),
    Pregunta(161, "snmp", (*(snmp.pedir(c) for c in COMUNIDADES), snmp.DESCUBRIR), _snmp),
    Pregunta(389, "cldap", (ldap.buscar(),), _cldap),
    Pregunta(500, "ike", tuple(ike.saludar(modo, galleta) for modo, galleta in _GALLETAS.items()), _ike),
    Pregunta(623, "ipmi", (_IPMI,), _ipmi),
    Pregunta(1194, "openvpn", (b"\x38" + _SESION + bytes(5),), _openvpn),
    Pregunta(1434, "mssql-browser", (b"\3",), _mssql),
    Pregunta(1900, "ssdp", (b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n',), _ssdp),
    Pregunta(5060, "sip", (b"OPTIONS sip:eye@localhost SIP/2.0\r\nVia: SIP/2.0/UDP localhost;branch=z9hG4bKeye;rport\r\nMax-Forwards: 70\r\nFrom: <sip:eye@localhost>;tag=eye\r\n"
                           b"To: <sip:eye@localhost>\r\nCall-ID: eye-of-god\r\nCSeq: 1 OPTIONS\r\nContact: <sip:eye@localhost>\r\nAccept: application/sdp\r\nContent-Length: 0\r\n\r\n",), _sip),
    Pregunta(5353, "mdns", (b"\0\0\0\0\0\1\0\0\0\0\0\0\x09_services\7_dns-sd\4_udp\5local\0\0\x0c\x80\1",), _mdns),
    Pregunta(5683, "coap", (_COAP,), _coap),
    Pregunta(11211, "memcached", (b"\0\1\0\0\0\1\0\0version\r\n",), _memcached),
]


# ---- lo que es un fallo -----------------------------------------------------

def _hallazgo(servicio: str, host: str, puerto: int, ficha: dict) -> Hallazgo | None:
    donde, evidencia = f"{host}:{puerto}", " ".join(x for x in (f"{puerto}/udp contesta", ficha.get("producto"), ficha.get("version"), ficha.get("saludo")) if x)
    if servicio == "snmp" and (comunidad := ficha.get("comunidad")):
        return Hallazgo(
            "servicio-sin-autenticar", f"SNMP atiende a la palabra de fábrica «{comunidad}»", "alta" if comunidad == "private" else "media", "confirmada", donde,
            descripcion="SNMP cuenta cómo está hecho el equipo por dentro: programas en marcha con sus argumentos, usuarios, redes. A veces hay contraseñas entre ellos."
                        + (" Con «private» se suele poder además cambiar la configuración." if comunidad == "private" else ""),
            evidencia=evidencia, reproducir=f"snmpwalk -v2c -c {comunidad} {host}", remedio="Usa SNMP versión 3 con usuario y contraseña, o ciérralo.")
    if servicio == "memcached":
        return Hallazgo(
            "servicio-sin-autenticar", "memcached atiende por UDP sin autenticación", "alta", "confirmada", donde,
            descripcion="Cualquiera puede leer lo que guarda, y por UDP sirve además para multiplicar ataques contra terceros.",
            evidencia=evidencia, reproducir=f"nmap -sU -p {puerto} --script memcached-info {host}", remedio="Desactiva UDP (-U 0) y limita el acceso por red.")
    if servicio == "tftp":
        return Hallazgo(
            "servicio-expuesto", "TFTP accesible: entrega ficheros sin preguntar quién los pide", "media", "confirmada", donde,
            descripcion="TFTP no tiene usuarios. Quien acierte el nombre de un fichero se lo lleva, y suele guardar configuraciones de red y de arranque.",
            evidencia=evidencia, reproducir=f"tftp {host} -c get startup-config", remedio="Ciérralo o déjalo solo para los equipos que arrancan con él.")
    if servicio == "ipmi":
        return Hallazgo(
            "servicio-expuesto", f"Gestión remota IPMI {ficha.get('version', '')} accesible", "alta" if ficha.get("version") == "2.0" else "media", "probable", donde,
            descripcion="Es el mando a distancia del equipo, por debajo del sistema. IPMI 2.0 entrega el resumen de la contraseña de cualquier usuario que exista, "
                        "sin entrar, y se puede romper después con calma (CVE-2013-4786).",
            evidencia=evidencia, reproducir=f"ipmitool -I lanplus -H {host} -U ADMIN -P x user list  # o el módulo ipmi_dumphashes de Metasploit",
            remedio="Llévalo a una red de gestión aparte.")
    if servicio == "ike" and ficha.get("agresivo"):
        quien = ficha.get("identidad", "")
        return Hallazgo(
            "vpn-modo-agresivo", "La VPN entrega el resumen de su clave compartida", "media", "confirmada", donde,
            descripcion="En «modo agresivo» el servidor se presenta y manda un resumen de la clave antes de comprobar quién llama. Con él se puede probar la clave sin volver a conectarse.",
            evidencia=evidencia + (f". Identidad: {quien}" if quien else ""), reproducir=f"ike-scan -M -A --pskcrack=resumen.txt {host}", remedio="Usa IKEv2, o el modo principal con certificados.")
    return None
