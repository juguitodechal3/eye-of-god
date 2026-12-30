"""Qué cuentan por dentro los servicios que no son una web.

A cada uno se le habla en su idioma y solo se le pregunta. Nada de probar contraseñas: como mucho se mira
si deja pasar a quien no pone ninguna. Lo de Windows (SMB, LDAP, Kerberos) está en `windows`.
"""

from __future__ import annotations

import contextlib
import re
import secrets
import socket
import struct
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .. import externas
from ..alcance import dominio_registrable, situar
from ..dns import ErrorDNS, Resolutor
from ..modelo import cuenta, limpiar, para_pegar
from ..motor import Contexto
from ..protocolos import mongo, recibir, rpc, snmp
from ..red import ErrorPeticion
from ..tls import ErrorCertificado, leer_certificado
from . import puertos, windows
from .dns import palabras, probar_transferencia, resolver_nuevos
from .servicio import ABRIBLE, Servicio
from .tocar import dejar

HILOS = 30
PIFIAS = (ErrorPeticion, ErrorDNS, OSError, ValueError, LookupError, TypeError, AttributeError, struct.error)  # contesta algo que no se entiende, o nada
MAXIMO_CARPETAS = 60  # las que se abren en un FTP
CARPETAS_DONDE_ESCRIBIR = 12
CUALQUIERA = {"*", "(everyone)", "everyone", "0.0.0.0/0", "0.0.0.0/0.0.0.0", "::/0"}
_NADIE = "ojo-no-existe-7f3a"


def ejecutar(ctx: Contexto) -> str:
    abiertos = _abiertos(ctx)
    tareas = [(s, p.mirar) for s in abiertos for p in PRUEBAS if p.toca(s)]
    tareas += [(s, _nombres_del_certificado) for s in abiertos if s.puerto in CIFRADOS]
    tareas += [(Servicio(ctx, s.ip, s.host, int(p), "SNMP"), _snmp) for s in {s.ip: s for s in _alcanzables(ctx)}.values()
               for p, d in s.ficha.get("udp", {}).items() if d["servicio"] == "snmp" and d.get("comunidad")]
    for _ in ctx.paralelo(lambda t: mirar(*t), tareas, HILOS, "servicios por dentro"):
        pass
    _leer_lo_de_nmap(ctx, abiertos)
    windows.con_programas(ctx, abiertos, mirar)
    windows.kerberos(ctx, abiertos, mirar)  # el último: aprovecha los usuarios que hayan dicho los demás
    resolver_nuevos(ctx, [n for n, f in ctx.estado.subdominios.items() if not f["ips"] and ctx.alcance.ip_de(n)])
    preguntar_a_su_dns(ctx)

    fichas = [ctx.estado.ips[ip] for ip in {s.ip for s in _alcanzables(ctx)}]
    partes = [cuenta(sum(len(f.get(clave, ())) for f in fichas), *formas) for clave, formas in
              (("usuarios", ("usuario", "usuarios")), ("carpetas", ("carpeta compartida", "carpetas compartidas"))) if any(f.get(clave) for f in fichas)]
    partes += [cuenta(len(ctx.estado.ficheros), "fichero a la vista", "ficheros a la vista")] if ctx.estado.ficheros else []
    return ", ".join(partes) or ("nada que contar" if abiertos else "no hay servicios que mirar")


def mirar(s: Servicio, como: Callable[[Servicio], None]) -> None:
    with contextlib.suppress(*PIFIAS):
        como(s)
    s.resumir()


def _alcanzables(ctx: Contexto) -> list[Servicio]:
    return [Servicio(ctx, ip, hosts[0], 0) for ip, hosts in puertos.equipos(ctx).items() if ip in ctx.estado.ips]


def _abiertos(ctx: Contexto) -> list[Servicio]:
    return [Servicio(ctx, ip, host, int(p), datos["servicio"]) for ip, hosts in puertos.equipos(ctx).items() for p, datos in ctx.estado.ips[ip]["puertos"].items()
            if (host := next((h for h in hosts if ctx.alcance.permite(h, int(p))), ""))]


# ---- bases de datos y pantallas sin contraseña ------------------------------

def _sin_llave(s: Servicio, que: str, severidad: str, evidencia: str, reproducir: str, descripcion: str = "") -> None:
    s.hallazgo("servicio-sin-autenticar", f"{que} deja entrar sin contraseña", severidad,
               descripcion=descripcion or "Cualquiera que llegue a este puerto puede leer y cambiar lo que guarda. Solo se ha comprobado que deja pasar.",
               evidencia=evidencia, reproducir=reproducir, remedio="Ponle contraseña y limita quién llega por red.")


def _mongodb(s: Servicio) -> None:
    respuesta = {}
    for pregunta in (mongo.LISTAR, mongo.LISTAR_ANTIGUO):
        with contextlib.suppress(OSError, ValueError, struct.error), s.abrir() as c:
            c.sendall(pregunta)
            cabecera = recibir(c, 16)
            respuesta = mongo.leer(cabecera + recibir(c, struct.unpack_from("<I", cabecera)[0] - 16))
            break
    if bases := [limpiar(b.get("name", ""), 60) for b in respuesta.get("databases", [])]:
        s.apuntar("Bases de datos de MongoDB", bases)
        _sin_llave(s, "MongoDB", "alta", "Bases: " + ", ".join(bases[:20]), f"mongosh mongodb://{s.activo} --eval 'show dbs'")


def _vnc(s: Servicio) -> None:
    with s.abrir() as c:
        version = recibir(c, 12)
        if version[:4] != b"RFB ":
            return
        antiguo = version[4:11] == b"003.003"
        c.sendall(b"RFB 003.003\n" if antiguo else b"RFB 003.008\n")
        tipos = [int.from_bytes(recibir(c, 4), "big")] if antiguo else [*recibir(c, recibir(c, 1)[0])]
    if 1 in tipos:
        _sin_llave(s, "VNC", "critica", f"{version.decode('latin-1').strip()}, formas de entrar: {', '.join(map(str, tipos))} (1 es sin contraseña)", f"vncviewer {s.host}::{s.puerto}",
                   "Es la pantalla del equipo, con su ratón y su teclado: quien llegue a este puerto lo maneja.")


def _x11(s: Servicio) -> None:
    with s.abrir() as c:
        c.sendall(b"l\0\x0b\0\0\0\0\0\0\0\0\0")
        if recibir(c, 8)[0] != 1:
            return
    _sin_llave(s, "La pantalla X11", "alta", "Acepta un programa nuevo sin pedir permiso", f"xwininfo -root -tree -display {s.host}:{max(0, s.puerto - 6000)}",
               "Se puede ver lo que hay en pantalla, leer lo que se teclea y escribir en su lugar.")


def _jdwp(s: Servicio) -> None:
    with s.abrir() as c:
        c.sendall(b"JDWP-Handshake")
        if recibir(c, 14) != b"JDWP-Handshake":
            return
    _sin_llave(s, "El depurador de Java (JDWP)", "critica", "Contesta al saludo «JDWP-Handshake»", f"jdb -attach {s.activo}",
               "Es para programadores: permite parar el programa y hacerle ejecutar cualquier orden del sistema.")


def _postgresql(s: Servicio) -> None:
    datos = b"user\0postgres\0database\0postgres\0\0"
    with s.abrir() as c:
        c.sendall(struct.pack(">II", len(datos) + 8, 196_608) + datos)
        if recibir(c, 9) != b"R\0\0\0\x08\0\0\0\0":
            return
    _sin_llave(s, "PostgreSQL", "critica", "Acepta al usuario postgres sin pedir contraseña", f"psql -h {s.host} -p {s.puerto} -U postgres -l",
               "Es el usuario que manda: lee y cambia todas las bases, y con «COPY … PROGRAM» ejecuta órdenes en el equipo.")


def _mysql(s: Servicio) -> None:
    def paquete(c) -> tuple[int, bytes]:
        cabecera = recibir(c, 4)
        return cabecera[3], recibir(c, int.from_bytes(cabecera[:3], "little"))

    with s.abrir() as c:
        turno, saludo = paquete(c)
        if saludo[0] != 10:
            return
        # Un solo intento, con root y la contraseña vacía.
        presentacion = struct.pack("<IIB", 0x0008_A205, 1 << 24, 33) + bytes(23) + b"root\0\0mysql_native_password\0"
        c.sendall(struct.pack("<I", len(presentacion))[:3] + bytes([turno + 1]) + presentacion)
        turno, respuesta = paquete(c)
        if respuesta[0] == 0xFE:  # pide decirlo de otra manera; vacía es igual en todas
            c.sendall(bytes([0, 0, 0, turno + 1]))
            turno, respuesta = paquete(c)
    if respuesta[0] == 0:
        _sin_llave(s, "MySQL", "critica", f"Acepta a root con la contraseña vacía ({limpiar(saludo[1:].split(bytes(1))[0].decode('latin-1'), 60)})", f"mysql -h {s.host} -P {s.puerto} -u root -e 'show databases'")


# ---- carpetas ---------------------------------------------------------------

def _compartida(s: Servicio, tipo: str, carpetas: list[str], severidad: str, evidencia: str, reproducir: str) -> None:
    s.hallazgo("carpeta-compartida", f"{tipo} deja ver {cuenta(len(carpetas), 'carpeta', 'carpetas')} a cualquiera: {limpiar(', '.join(carpetas), 80)}", severidad,
               descripcion="Se llega sin cuenta. Suelen guardar copias de seguridad, configuraciones y documentos de dentro.",
               evidencia=evidencia, reproducir=reproducir, remedio="Comparte solo con quien haga falta y pide cuenta.")


def _llamar(s: Servicio, puerto: int, programa: int, version: int, funcion: int) -> bytes:
    with s.ctx.cliente.tcp(s.host, puerto, s.ip, 6) as c:
        c.settimeout(6)
        mensaje = rpc.llamar(programa, version, funcion)
        c.sendall(struct.pack(">I", 0x8000_0000 | len(mensaje)) + mensaje)
        respuesta, final = b"", False
        while not final:
            marca = recibir(c, 4)
            final, respuesta = bool(marca[0] & 0x80), respuesta + recibir(c, int.from_bytes(marca, "big") & 0x7FFF_FFFF)
    return rpc.leer_respuesta(respuesta)


def _nfs(s: Servicio) -> None:
    lista = rpc.programas(_llamar(s, s.puerto, rpc.PORTMAP, 2, 4))
    s.apuntar("Programas RPC", sorted({f"{rpc.NOMBRES.get(p, p)} en {puerto}/{'tcp' if por == 6 else 'udp'}" for p, _, por, puerto in lista}))
    montar = sorted({(version, puerto) for p, version, por, puerto in lista if p == rpc.MOUNTD and por == 6}, reverse=True)
    if not montar:
        return
    version, puerto = montar[0]
    carpetas = rpc.carpetas(_llamar(s, puerto, rpc.MOUNTD, version, 5))
    for carpeta, quienes in carpetas:
        s.carpeta(carpeta, "NFS", "cualquiera" if not quienes or CUALQUIERA & {*quienes} else f"solo {', '.join(quienes[:6])}")
    if libres := [c for c, quienes in carpetas if not quienes or CUALQUIERA & {*quienes}]:
        _compartida(s, "NFS", libres, "alta", "\n".join(f"{c}: {', '.join(q) or 'cualquiera'}" for c, q in carpetas),
                    para_pegar(["showmount", "-e", s.host], ["sudo", "mount", "-t", "nfs", f"{s.host}:{libres[0]}", "/mnt"]))


def _rsync(s: Servicio) -> None:
    def hablar(que: str) -> list[str]:
        with s.abrir() as c, c.makefile("rb") as leer:
            if not leer.readline(200).startswith(b"@RSYNCD:"):
                raise ValueError("no es rsync")
            c.sendall(b"@RSYNCD: 31.0\n" + que.encode() + b"\n")
            lineas = []
            while len(lineas) < 500 and (linea := leer.readline(2_000)):
                lineas.append(linea.decode("utf-8", "replace").rstrip("\r\n"))
                if lineas[-1].startswith(("@RSYNCD:", "@ERROR")):
                    break
        return lineas

    modulos = [(nombre.strip(), comentario) for nombre, corte, comentario in (l.partition("\t") for l in hablar("")) if corte and nombre.strip()]
    libres = []
    for modulo, comentario in modulos[:30]:
        final = hablar(modulo)[-1]
        libres += [modulo] if final.startswith("@RSYNCD: OK") else []
        s.carpeta(modulo, "rsync", "lectura" if final.startswith("@RSYNCD: OK") else "pide contraseña" if "AUTHREQD" in final else "sin acceso", comentario)
    if not libres:
        return
    _compartida(s, "rsync", libres, "alta", "\n".join(f"{m}: {c}".rstrip(": ") for m, c in modulos), para_pegar(["rsync", "-av", "--list-only", f"rsync://{s.activo}/{libres[0]}/"]))
    if s.ctx.opciones.externas and externas.instalada("rsync"):
        for modulo in libres:
            orden = ["rsync", "--list-only", "-r", "--timeout=20", "--contimeout=10", f"rsync://{s.ip if ':' not in s.ip else f'[{s.ip}]'}:{s.puerto}/{modulo}/"]
            for linea in s.ctx.externa(orden, 90).texto.splitlines():
                if m := re.match(r"-\S{9}\s+([\d.,]+)\s+(\d{4}/\d\d/\d\d) (\S+) (.+)", linea):
                    s.fichero("rsync", f"{modulo}/{m[4]}", int(re.sub(r"\D", "", m[1])), f"{m[2]} {m[3]}")

        def bajar(ruta: str) -> bytes:
            with tempfile.TemporaryDirectory(prefix="ojo-") as carpeta:
                s.ctx.externa(["rsync", "-s", "--timeout=20", "--contimeout=10", f"rsync://{s.ip if ':' not in s.ip else f'[{s.ip}]'}:{s.puerto}/{ruta}", f"{carpeta}/copia"], 60, cabe=ABRIBLE)
                return Path(carpeta, "copia").read_bytes()
        s.abrir_delicados(bajar)


def _ftp(s: Servicio) -> None:
    with s.abrir(8) as c, c.makefile("rb") as leer:
        def orden(texto: str = "") -> str:
            """Manda una orden y devuelve la última línea de lo que contesta."""
            if texto:
                c.sendall(texto.encode("utf-8", "surrogateescape") + b"\r\n")
            while linea := leer.readline(4_000):
                if re.match(rb"\d{3} ", linea):
                    return linea.decode("latin-1").strip()
            raise ValueError("cortó")

        def canal() -> socket.socket:
            """Por donde van los datos: lo elige el servidor cada vez."""
            if m := re.search(r"\(\|\|\|(\d+)\|\)", orden("EPSV")):
                puerto = int(m[1])
            else:
                partes = re.search(r"(\d{1,3}),(\d{1,3})\)?\.?$", orden("PASV"))
                puerto = int(partes[1]) * 256 + int(partes[2])
            abierto = s.ctx.cliente.tcp(s.host, puerto, s.ip, 6)
            abierto.settimeout(8)
            return abierto

        def bajar(que: str) -> bytes:
            with canal() as datos:
                if orden(que)[0] != "1":
                    return b""
                bruto = b""
                while len(bruto) < 1_000_000 and (trozo := datos.recv(65_536)):
                    bruto += trozo
            orden()
            return bruto

        def listar(que: str) -> list[str]:
            return bajar(que).decode("utf-8", "surrogateescape").splitlines()

        orden()
        if not orden("USER anonymous").startswith("230") and not orden("PASS anonymous@example.com").startswith("230"):
            return
        orden("TYPE I")
        todo = "LIST -a"  # enseña también lo oculto; no todos lo entienden
        lineas = listar(f"{todo} /")
        if not lineas:
            todo, lineas = "LIST", listar("LIST /")
        por_mirar, vistas, carpetas = [("", lineas)], 0, []
        while por_mirar and vistas < MAXIMO_CARPETAS:
            dentro, lineas = por_mirar.pop(0)
            vistas += 1
            carpetas.append(dentro)
            for linea in lineas or listar(f"{todo} {dentro}"):
                if not (leida := _de_una_lista(linea)) or leida[0] in (".", ".."):
                    continue
                nombre, es_carpeta, tamano, fecha = leida
                if es_carpeta:
                    por_mirar.append((f"{dentro}/{nombre}", []))
                else:
                    s.fichero("ftp", f"{dentro}/{nombre}", tamano, fecha)
        s.abrir_delicados(lambda ruta: bajar(f"RETR {ruta}"))
        if s.ctx.se_toca(s.ip):
            _ftp_se_escribe(s, orden, canal, carpetas)
        with contextlib.suppress(*PIFIAS):
            orden("QUIT")


def _ftp_se_escribe(s: Servicio, orden: Callable[[str], str], canal: Callable[[], socket.socket], carpetas: list[str]) -> None:
    """Deja un fichero de texto en cada carpeta y lo borra."""
    se_puede = []
    for carpeta in carpetas[:CARPETAS_DONDE_ESCRIBIR]:
        nombre = f"{carpeta}/ojo{secrets.token_hex(4)}.txt"
        with contextlib.suppress(*PIFIAS):
            with canal() as datos:
                if orden(f"STOR {nombre}")[0] != "1":
                    continue
                datos.sendall(b"Prueba de Eye of God. Se puede borrar.\r\n")
            if not orden("")[0] == "2":
                continue
            se_puede.append(carpeta or "/")
            if not orden(f"DELE {nombre}").startswith("2"):
                dejar(s.ctx, f"ftp://{s.activo}{carpeta}/", f"ftp://{s.activo}{nombre}")
    if se_puede:
        s.hallazgo("ftp-escritura", "El FTP deja subir ficheros a cualquiera", "alta", descripcion="Si alguna de esas carpetas se ve también desde la web, subir un programa es quedarse con el servidor.",
                   evidencia="Se pudo escribir en: " + limpiar(", ".join(se_puede), 400), reproducir=para_pegar(["curl", "-T", "fichero.txt", f"ftp://{s.activo}{'' if se_puede[0] == '/' else se_puede[0]}/"]), remedio="Quita la escritura a los anónimos o pide una cuenta.")


def _de_una_lista(linea: str) -> tuple[str, bool, int, str] | None:
    """(nombre, si es carpeta, tamaño, fecha) de una línea de FTP, a la manera de Unix o a la de Windows."""
    if m := re.match(r"([-dl])\S{9,10}\s+\d+\s+\S+\s+\S+\s+(\d+)\s+(\w{3}\s+\d+\s+[\d:]+)\s(.+)", linea):
        return m[4].split(" -> ")[0], m[1] == "d", int(m[2]), m[3]
    if m := re.match(r"(\d\d-\d\d-\d{2,4}\s+\d\d:\d\d(?:[AP]M)?)\s+(<DIR>|\d+)\s+(.+)", linea):
        return m[3], m[2] == "<DIR>", 0 if m[2] == "<DIR>" else int(m[2]), m[1]
    return None


# ---- lo que cuentan de sí mismos --------------------------------------------

_ARBOLES = {  # rama de SNMP → qué hay en ella
    "SNMP: argumentos de los programas": "1.3.6.1.2.1.25.4.2.1.5",
    "SNMP: programas en marcha": "1.3.6.1.2.1.25.4.2.1.4",
    "SNMP: programas instalados": "1.3.6.1.2.1.25.6.3.1.2",
    "SNMP: salida de órdenes propias": "1.3.6.1.4.1.8072.1.3.2.3.1.2",
    "SNMP: contacto, nombre y lugar": "1.3.6.1.2.1.1",
    "SNMP: direcciones del equipo": "1.3.6.1.2.1.4.20.1.1",
    "SNMP: carpetas compartidas": "1.3.6.1.4.1.77.1.2.27.1.1",
}
_USUARIOS_SNMP = "1.3.6.1.4.1.77.1.2.25"
MAXIMO_SNMP = 1_500


def _snmp(s: Servicio) -> None:
    comunidad = s.ficha["udp"][str(s.puerto)]["comunidad"]

    def recorrer(raiz: str) -> list[str]:
        desde, valores = raiz, []
        while len(valores) < MAXIMO_SNMP:
            lista = next((r[2] for _ in range(3) for datos in s.ctx.cliente.udp(s.host, s.puerto, s.ip, [snmp.pedir(comunidad, desde, snmp.SIGUIENTES, 12)], 2)
                          if (r := snmp.leer_respuesta(datos))), [])
            dentro = [(nombre, valor) for nombre, valor in lista if nombre.startswith(f"{raiz}.")]
            valores += [valor for _, valor in dentro]
            if not dentro or len(dentro) < len(lista) or dentro[-1][0] == desde:
                break
            desde = dentro[-1][0]
        return valores

    for titulo, raiz in _ARBOLES.items():
        with contextlib.suppress(*PIFIAS):
            s.apuntar(titulo, [v for v in recorrer(raiz) if v and v != "127.0.0.1"])
    for usuario in recorrer(_USUARIOS_SNMP):
        s.usuario(usuario)


def _smtp(s: Servicio) -> None:
    """Quién es, si dice qué usuarios hay y si reenvía correo de cualquiera. No llega a mandar ninguno."""
    with s.abrir(10) as c, c.makefile("rb") as leer:
        def orden(texto: str = "") -> str:
            if texto:
                c.sendall(texto.encode() + b"\r\n")
            while linea := leer.readline(2_000):
                if re.match(rb"\d{3} ", linea):
                    return linea.decode("latin-1").strip()
            raise ValueError("cortó")

        if m := re.match(r"220 (\S+)", orden()):
            s.se_llama(m[1], "su correo")
        if orden("EHLO ojo.example").startswith("5"):
            orden("HELO ojo.example")
        if orden(f"VRFY {_NADIE}")[:3] in ("550", "551", "553") and orden("VRFY root")[:3] in ("250", "251", "252"):
            s.hallazgo("usuarios-a-la-vista", "El correo dice qué usuarios existen", "baja",
                       descripcion="Contesta distinto cuando el usuario existe, así que se puede sacar la lista de cuentas del equipo.",
                       evidencia="VRFY root lo acepta y a uno inventado lo rechaza", reproducir=f"nc -v {s.host} {s.puerto}  # y luego: VRFY root", remedio="Desactiva VRFY y EXPN.")
            for nombre in windows.CORRIENTES:
                if orden(f"VRFY {nombre}")[:3] in ("250", "251", "252"):  # el 252 es un «puede», pero este a los inventados les dice que no
                    s.usuario(nombre)
        if orden("MAIL FROM:<ojo@example.com>")[0] == "2" and orden("RCPT TO:<ojo@example.org>")[0] == "2":
            s.hallazgo("correo-abierto", "El servidor de correo reenvía mensajes de cualquiera", "media",
                       descripcion="Acepta un remitente y un destinatario que no son suyos. Sirve para mandar correo basura o engaños en su nombre. No se ha enviado nada.",
                       evidencia="MAIL FROM:<ojo@example.com> y RCPT TO:<ojo@example.org> aceptados", reproducir=f"nmap -p {s.puerto} --script smtp-open-relay {s.host}",
                       remedio="Exige cuenta para reenviar.")
        orden("RSET")


CIFRADOS = {465, 563, 636, 853, 990, 992, 993, 994, 995, 3269, 5061, 5671, 5986, 6679, 6697, 8883}


def _nombres_del_certificado(s: Servicio) -> None:
    with s.abrir() as c, s.ctx.cliente.cifrar(c, "") as cifrada:
        nombres_de(s, cifrada)


def nombres_de(s: Servicio, cifrada) -> None:
    """Los certificados llevan escrito para qué nombres son."""
    with contextlib.suppress(ErrorCertificado, ValueError):
        for nombre in leer_certificado(cifrada.getpeercert(binary_form=True) or b"").get("nombres", [])[:20]:
            s.se_llama(nombre, "certificado")


def _leer_lo_de_nmap(ctx: Contexto, abiertos: list[Servicio]) -> None:
    """Los guiones de nmap también sacan nombres: los que salen al empezar a identificarse."""
    for s in abiertos:
        for texto in s.ficha["puertos"].get(str(s.puerto), {}).get("detalles", {}).values():
            campos = dict(re.findall(r"(DNS_Computer_Name|DNS_Domain_Name|DNS_Tree_Name): (\S+)", texto))
            dominio = campos.get("DNS_Domain_Name", "")
            s.equipo(nombre=campos.get("DNS_Computer_Name", ""), dominio=dominio if "." in dominio else "")
            for nombre in campos.values():
                s.se_llama(nombre, "nmap")


# ---- su propio servidor de nombres ------------------------------------------

def preguntar_a_su_dns(ctx: Contexto) -> int:
    """Un equipo que lleva su DNS conoce nombres que el de todos no. Se le piden la zona entera y los más corrientes. Devuelve cuántos eran nuevos."""
    antes = len(ctx.estado.subdominios)
    for s in _alcanzables(ctx):
        donde = next((p for p, d in [*s.ficha["puertos"].items(), *s.ficha.get("udp", {}).items()] if p == "53" or d["servicio"] in ("dns", "domain")), "")
        if not donde or not ctx.alcance.permite(s.host, int(donde)):
            continue
        s.puerto, vistas = int(donde), s.ficha.setdefault("zonas", [])
        propias = {s.ficha.get("equipo", {}).get("dominio", ""), *(z[2:] for z in ctx.estado.virtuales if z.startswith("*.") and situar(ctx.estado.virtuales, z[2:]) == s.ip)}
        for zona in sorted(z for z in propias if "." in z and z not in vistas):
            vistas.append(zona)
            with contextlib.suppress(*PIFIAS):
                _zona_de(ctx, s, zona)
    return len(ctx.estado.subdominios) - antes


def _zona_de(ctx: Contexto, s: Servicio, zona: str) -> None:
    for nombre in probar_transferencia(ctx, zona, [s.ip], s.puerto):
        s.se_llama(nombre, "su DNS")
    suyo = Resolutor([f"[{s.ip}]:{s.puerto}" if ":" in s.ip else f"{s.ip}:{s.puerto}"], tiempo=2, intentos=2, ritmo=max(200, ctx.opciones.ritmo * 20), hosts={}, cancelado=ctx.cancelado)
    comodin = suyo.comodin(zona)

    def preguntar(nombre: str) -> list[str]:
        with contextlib.suppress(ErrorDNS):
            return [v for v in suyo.consultar(nombre).valores("A") if v not in comodin]
        return []
    otros = []
    for nombre, valores in ctx.paralelo(preguntar, [zona, *(f"{p}.{zona}" for p in palabras(ctx))], 40, f"nombres en el DNS de {s.ip}"):
        if s.ip in valores:
            s.se_llama(nombre, "su DNS")
        elif valores:
            otros.append(f"{nombre}: {', '.join(valores)}")
    s.apuntar("Su DNS conoce además", sorted(otros))
    resolver_nuevos(ctx, [n for n, f in ctx.estado.subdominios.items() if dominio_registrable(n) == dominio_registrable(zona) and not f["ips"]])


# ---- a quién se le hace cada pregunta ---------------------------------------

@dataclass(frozen=True)
class Prueba:
    mirar: Callable[[Servicio], None]
    nombres: frozenset[str]  # cómo lo llama nmap
    puertos: frozenset[int]  # dónde suele estar, para cuando nadie lo ha identificado

    def toca(self, s: Servicio) -> bool:
        return s.nombre.lower() in self.nombres or s.puerto in self.puertos and s.nombre in ("", puertos.SERVICIOS.get(s.puerto, ""), "unknown", "tcpwrapped", "http", "https")


def _prueba(mirar: Callable, nombres: str, *puertos_habituales: int) -> Prueba:
    return Prueba(mirar, frozenset(nombres.split()), frozenset(puertos_habituales))


PRUEBAS = [
    _prueba(_mongodb, "mongodb mongod", 27017),
    _prueba(_vnc, "vnc vnc-1", 5900, 5901),
    _prueba(_x11, "x11 x11:0 x11:1", 6000),
    _prueba(_jdwp, "jdwp", 5005),
    _prueba(_postgresql, "postgresql", 5432),
    _prueba(_mysql, "mysql mariadb", 3306),
    _prueba(_nfs, "rpcbind sunrpc", 111),
    _prueba(_rsync, "rsync", 873),
    _prueba(_ftp, "ftp", 21, 2121),
    _prueba(_smtp, "smtp submission", 25, 587),
    _prueba(windows.smb, "microsoft-ds smb netbios-ssn netbios", 139, 445),
    _prueba(windows.directorio, "ldap ldaps ldapssl globalcatldap globalcatldapssl", 389, 636, 3268, 3269),
    _prueba(windows.rdp, "ms-wbt-server rdp ssl/ms-wbt-server", 3389),
    _prueba(windows.winrm, "winrm wsman", 5985, 5986, 47001),
    _prueba(windows.direcciones, "msrpc", 135),
]
