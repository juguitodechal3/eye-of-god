"""Lo que cuentan por dentro los servicios que no son una web."""

import base64
import json
import os
import shlex
import socket
import ssl
import struct
import threading
import time
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

from ojodedios import externas
from ojodedios.analisis.ficheros import sospecha
from ojodedios.fases import servicio, servicios, windows
from ojodedios.protocolos import ber, ldap, mongo, ntlm, smb
from tests.laboratorio import ServidorDNS, ServidorHTTP, ServidorTCP, carpeta_temporal, certificado
from tests.objetivo import TEXTO, Objetivo, contexto


def reto(equipo="DC01", dominio="olimpo.htb", adelanto=0, compilacion=17763):
    """Un reto NTLM como el que da un Windows."""
    hora = int((datetime.now(UTC) + timedelta(seconds=adelanto) - datetime(1601, 1, 1, tzinfo=UTC)).total_seconds() * 10_000_000)
    campos = [(2, dominio.split(".")[0].upper()), (1, equipo), (4, dominio), (3, f"{equipo.lower()}.{dominio}"), (5, dominio)]
    ficha = b"".join(struct.pack("<HH", t, len(v) * 2) + v.encode("utf-16-le") for t, v in campos) + struct.pack("<HHQ", 7, 8, hora) + bytes(4)
    return b"NTLMSSP\0" + struct.pack("<IHHIIQQHHI", 2, 0, 0, 56, 0xA2898205, 1, 0, len(ficha), len(ficha), 56) + struct.pack("<BBHI", 10, 0, compilacion, 0x0F000000) + ficha


def leer_marco(conexion):
    largo = struct.unpack(">I", conexion.recv(4, socket.MSG_WAITALL))[0] & 0xFFFFFF
    return conexion.recv(largo, socket.MSG_WAITALL)


def un_smb(firma=False, antiguo=False, **datos):
    def atender(conexion):
        pedido = leer_marco(conexion)
        if pedido[:4] == b"\xffSMB":
            if antiguo:
                cuerpo = b"\xffSMB\x72" + bytes(4) + b"\x98" + bytes(22) + b"\x11" + b"\0\0" + bytes(40)
                conexion.sendall(struct.pack(">I", len(cuerpo)) + cuerpo)
            return
        while pedido:
            cuerpo = b"\xfeSMB" + bytes(60)
            cuerpo += struct.pack("<HHHH", 65, 3 if firma else 1, 0x0302, 0) + bytes(100) if pedido[12] == 0 else struct.pack("<HHHH", 9, 0, 72, 300) + reto(**datos)
            conexion.sendall(struct.pack(">I", len(cuerpo)) + cuerpo)
            pedido = leer_marco(conexion)
    return atender


def un_directorio(usuarios=(), cerrado=False):
    """Un directorio LDAP con esta gente. Si está cerrado solo enseña su propia ficha."""
    def ficha(donde, atributos):
        return ber.secuencia(ber.entero(1), ber.secuencia(ber.octetos(donde), ber.secuencia(*(
            ber.secuencia(ber.octetos(k), ber.secuencia(*(ber.octetos(v) for v in vs), etiqueta=0x31)) for k, vs in atributos.items())), etiqueta=0x64))

    def fin(codigo):
        return ber.secuencia(ber.entero(1), ber.secuencia(ber.entero(codigo, 0x0A), ber.octetos(b""), ber.octetos(b""), etiqueta=0x65))

    def atender(conexion):
        while datos := conexion.recv(4000):
            base = ber.hijos(ber.hijos(ber.leer(datos)[1])[1][1])[0][1].decode()
            if not base:
                conexion.sendall(ficha("", {"dnsHostName": ["dc01.olimpo.htb"], "defaultNamingContext": ["DC=olimpo,DC=htb"], "namingContexts": ["DC=olimpo,DC=htb"]}) + fin(0))
            elif cerrado:
                conexion.sendall(fin(1))
            else:
                bruto = b"".join(ficha(f"CN={u['sAMAccountName'][0]},DC=olimpo,DC=htb", u) for u in usuarios) + fin(0)
                conexion.sendall(bruto[:200])  # una lista larga llega a trozos
                conexion.sendall(bruto[200:])
    return atender


def un_kerberos(sin_probar=("hermes",), existen=("administrator",), adelanto=0, dominio="OLIMPO.HTB"):
    campo = lambda n, x: ber.tlv(0xA0 | n, x)
    texto = lambda x: ber.octetos(x, 0x1B)

    def atender(conexion):
        cuerpo = {e & 31: ber.leer(c)[1] for e, c in ber.hijos(ber.leer(ber.leer(leer_marco(conexion))[1])[1])}[4]
        partes = {e & 31: ber.leer(c)[1] for e, c in ber.hijos(cuerpo)}
        usuario = ber.hijos(ber.leer(ber.hijos(partes[1])[1][1])[1])[0][1].decode()
        reino = partes[2].decode()
        if usuario in sin_probar:
            cifrado = ber.secuencia(campo(0, ber.entero(23)), campo(2, ber.octetos(bytes(range(16)) + b"cifrado")))
            r = ber.tlv(0x6B, ber.secuencia(campo(0, ber.entero(5)), campo(1, ber.entero(11)), campo(3, texto(reino)), campo(4, ber.secuencia()), campo(5, ber.secuencia()), campo(6, cifrado)))
        else:
            codigo = 68 if reino != dominio else 25 if usuario in existen else 6
            hora = (datetime.now(UTC) + timedelta(seconds=adelanto)).strftime("%Y%m%d%H%M%SZ")
            r = ber.tlv(0x7E, ber.secuencia(campo(0, ber.entero(5)), campo(1, ber.entero(30)), campo(4, ber.octetos(hora, 0x18)), campo(5, ber.entero(1)),
                                            campo(6, ber.entero(codigo)), campo(9, texto(reino)), campo(10, ber.secuencia())))
        conexion.sendall(struct.pack(">I", len(r)) + r)
    return atender


def recibir(conexion, cuantos):
    """Justo esos octetos, lleguen como lleguen."""
    datos = b""
    while len(datos) < cuantos and (trozo := conexion.recv(cuantos - len(datos))):
        datos += trozo
    return datos


class ConServicios(unittest.TestCase):
    def revisar(self, alcance="127.0.0.1", opciones=None, udp=None, nombres=(), virtuales=(), **puertos):
        """Pasa la fase con estos servicios de mentira: nombre=función que atiende, o =puerto si ya hay uno."""
        o = Objetivo()
        self.addCleanup(o.cerrar)
        self.puertos = {}
        for servicio, atender in puertos.items():
            servicio = servicio.replace("_", "-")
            if not isinstance(atender, int):
                s = ServidorTCP(atender)
                self.addCleanup(s.cerrar)
                atender = s.puerto
            self.puertos[servicio] = atender
        ctx = contexto(self, o, alcance=alcance, **(opciones or {}))
        ctx.estado.ips["127.0.0.1"] = {"nombres": list(nombres), "asn": "", "organizacion": "", "proveedor": "", "cdn": False, "udp": udp or {},
                                       "puertos": {str(p): {"servicio": s, "producto": "", "version": "", "saludo": ""} for s, p in self.puertos.items()}}
        ctx.estado.virtuales.update(dict.fromkeys(virtuales, "127.0.0.1"))
        self.resumen = servicios.ejecutar(ctx)
        self.ctx, self.ficha = ctx, ctx.estado.ips["127.0.0.1"]
        return {h.tipo: h for h in ctx.estado.hallazgos.values()}


class SinContrasena(ConServicios):
    """Bases de datos y pantallas que dejan pasar a cualquiera."""

    def test_mongo_dice_que_bases_tiene(self):
        def atender(conexion):
            largo = struct.unpack("<I", conexion.recv(4))[0]
            conexion.recv(largo - 4, socket.MSG_WAITALL)
            documento = b"\x04databases\0" + mongo.documento(b"\x030\0" + mongo.documento(b"\x02name\0\x07\0\0\0olimpo\0")) + b"\x01ok\0" + struct.pack("<d", 1)
            conexion.sendall(mongo.mensaje(mongo.documento(documento)))
        h = self.revisar(mongodb=atender)["servicio-sin-autenticar"]
        self.assertEqual((h.severidad, "olimpo" in h.evidencia), ("alta", True))

    def test_mongo_con_clave(self):
        def atender(conexion):
            conexion.recv(1000)
            conexion.sendall(mongo.mensaje(mongo.documento(b"\x01ok\0" + struct.pack("<d", 0) + b"\x10code\0" + struct.pack("<i", 13))))
        self.assertEqual(self.revisar(mongodb=atender), {})

    def vnc(self, tipos):
        def atender(conexion):
            conexion.sendall(b"RFB 003.008\n")
            conexion.recv(12)
            conexion.sendall(bytes([len(tipos), *tipos]))
        return self.revisar(vnc=atender)

    def test_vnc(self):
        self.assertEqual(list(self.vnc([2, 1])), ["servicio-sin-autenticar"])
        self.assertEqual(self.vnc([2, 16]), {})

    def test_postgres(self):
        for respuesta, falla in ((b"R\0\0\0\x08\0\0\0\0", True), (b"R\0\0\0\x0c\0\0\0\5sal!", False), (b"E\0\0\0\x09error", False)):
            with self.subTest(respuesta):
                def atender(conexion):
                    conexion.recv(1000)
                    conexion.sendall(respuesta)
                self.assertEqual("servicio-sin-autenticar" in self.revisar(postgresql=atender), falla)

    def test_mysql(self):
        saludo = b"\x0a8.0.36\0" + bytes(60)
        for respuestas, falla in (([b"\0\0\0\2\0\0\0"], True), ([b"\xff\x15\x04#28000Access denied"], False), ([b"\xfemysql_native_password\0sal", b"\0\0\0\2\0\0\0"], True)):
            with self.subTest(respuestas):
                def atender(conexion):
                    for i, r in enumerate([saludo, *respuestas]):
                        conexion.sendall(struct.pack("<I", len(r))[:3] + bytes([i * 2]) + r)
                        conexion.recv(1000)
                self.assertEqual("servicio-sin-autenticar" in self.revisar(mysql=atender), falla)

    def test_jdwp_es_ejecutar_lo_que_se_quiera(self):
        h = self.revisar(jdwp=lambda c: c.sendall(c.recv(14)))["servicio-sin-autenticar"]
        self.assertEqual(h.severidad, "critica")

    def test_pantalla_x11_abierta(self):
        self.assertIn("servicio-sin-autenticar", self.revisar(X11=lambda c: (c.recv(12), c.sendall(b"\1\0\x0b\0\0\0\0\0"))))
        self.assertEqual(self.revisar(X11=lambda c: (c.recv(12), c.sendall(b"\0\x10\x0b\0\0\0\4\0No protocol"))), {})


class Compartidas(ConServicios):
    def nfs(self, *carpetas):
        """Un portmapper y un mountd que comparten esto."""
        def contestar(conexion, cuerpo):
            pedido = leer_marco(conexion)
            r = pedido[:4] + struct.pack(">5I", 1, 0, 0, 0, 0) + cuerpo
            conexion.sendall(struct.pack(">I", 0x80000000 | len(r)) + r)
        xdr = lambda x: struct.pack(">I", len(x)) + x.encode() + bytes(-len(x) % 4)
        lista = b"".join(struct.pack(">I", 1) + xdr(c) + b"".join(struct.pack(">I", 1) + xdr(q) for q in quienes) + bytes(4) for c, quienes in carpetas) + bytes(4)
        mountd = ServidorTCP(lambda c: contestar(c, lista))
        self.addCleanup(mountd.cerrar)
        return lambda c: contestar(c, struct.pack(">10I", 1, 100_003, 3, 6, 2049, 1, 100_005, 3, 6, mountd.puerto) + bytes(4))

    def test_nfs_para_cualquiera(self):
        h = self.revisar(rpcbind=self.nfs(("/srv/copias", ["*"]), ("/home", ["10.0.0.0/8"])))["carpeta-compartida"]
        self.assertEqual((h.severidad, "/srv/copias" in h.evidencia, "/home" in h.titulo), ("alta", True, False))
        self.assertEqual([(c["nombre"], c["tipo"]) for c in self.ficha["carpetas"]], [("/srv/copias", "NFS"), ("/home", "NFS")])

    def test_un_nombre_con_trampa_no_ejecuta_nada_al_pegar_la_orden(self):
        """La orden para repetirlo se copia y se pega en una terminal, y el nombre de la carpeta lo pone el objetivo."""
        trampa = "x;touch $(id)`id`"
        self.assertIn(f"mount -t nfs '127.0.0.1:/srv/{trampa}' /mnt", self.revisar(rpcbind=self.nfs((f"/srv/{trampa}", ["*"])))["carpeta-compartida"].reproducir)
        h = self.revisar(rsync=self.rsync(trampa))["carpeta-compartida"]
        self.assertTrue(h.reproducir.endswith(f"/{trampa}/'"), h.reproducir)

    def test_nfs_solo_para_los_suyos(self):
        self.assertEqual(self.revisar(rpcbind=self.nfs(("/home", ["10.0.0.0/8"]))), {})

    def rsync(self, abierta):
        def atender(conexion):
            conexion.sendall(b"@RSYNCD: 31.0 sha512\n")
            with conexion.makefile("rb") as leer:
                leer.readline()
                pedido = leer.readline().strip()
            conexion.sendall({b"": b"%s         \tCopias de la web\nprivado        \t\n@RSYNCD: EXIT\n" % abierta.encode(), abierta.encode(): b"@RSYNCD: OK\n"}.get(pedido, b"@RSYNCD: AUTHREQD sal\n"))
        return atender

    def test_rsync(self):
        h = self.revisar(rsync=self.rsync("copias"))["carpeta-compartida"]
        self.assertIn("copias", h.titulo)
        self.assertEqual([(c["nombre"], c["permiso"]) for c in self.ficha["carpetas"]], [("copias", "lectura"), ("privado", "pide contraseña")])

    def test_ftp_anonimo_ensena_lo_que_tiene(self):
        listas = {"/": "drwxr-xr-x 2 0 0 4096 Jan 01 2024 copias\r\n-rw-r--r-- 1 0 0 12 Jan 01 2024 leeme.txt\r\n", "/copias": "-rw-r--r-- 1 0 0 2048 Jan 01 2024 claves.kdbx\r\n01-02-24  10:11AM       <DIR>          viejo\r\n",
                  "/copias/viejo": ""}

        def atender(conexion):
            conexion.sendall(b"220-Hola\r\n220 FTP\r\n")
            datos, resto = None, b""
            while trozo := conexion.recv(1000):
                resto += trozo
                while b"\r\n" in resto:
                    linea, resto = resto.split(b"\r\n", 1)
                    orden, _, que = linea.decode().partition(" ")
                    if orden == "EPSV":
                        datos = socket.create_server(("127.0.0.1", 0))
                        conexion.sendall(b"229 Entering Extended Passive Mode (|||%d|)\r\n" % datos.getsockname()[1])
                    elif orden == "LIST":
                        conexion.sendall(b"150 Va\r\n")
                        with datos, datos.accept()[0] as canal:
                            canal.sendall(listas[que.removeprefix("-a ") or "/"].encode())
                        conexion.sendall(b"226 Ya\r\n")
                    elif orden == "RETR":
                        datos.close()
                        conexion.sendall(b"550 No\r\n")
                    else:
                        conexion.sendall({"USER": b"331 Clave\r\n", "PASS": b"230 Dentro\r\n"}.get(orden, b"200 Vale\r\n"))
        hallazgos = self.revisar(ftp=atender)
        self.assertEqual([(f["donde"].split("/", 3)[3], f["tamano"]) for f in self.ctx.estado.ficheros], [("copias/claves.kdbx", 2048), ("leeme.txt", 12)])
        self.assertIn("claves.kdbx", hallazgos["fichero-delicado"].evidencia)


class Windows(ConServicios):
    def test_dice_como_se_llama_y_que_sistema_tiene(self):
        hallazgos = self.revisar(microsoft_ds=un_smb(adelanto=25_200))
        equipo = self.ficha["equipo"]
        self.assertEqual((equipo["nombre"], equipo["dominio"], equipo["sistema"]), ("dc01.olimpo.htb", "olimpo.htb", "Windows 10 (1809) o Server 2019, compilación 17763"))
        self.assertAlmostEqual(equipo["desfase"], 25_200, delta=5)
        self.assertEqual({t: h.severidad for t, h in hallazgos.items()}, {"smb-sin-firma": "baja"})
        self.assertEqual(self.ctx.estado.virtuales["dc01.olimpo.htb"], "127.0.0.1")
        self.assertIn("olimpo.htb", self.ctx.estado.subdominios)

    def test_con_firma_y_sin_la_version_antigua_no_hay_nada_que_decir(self):
        self.assertEqual(self.revisar(microsoft_ds=un_smb(firma=True)), {})

    def test_la_version_antigua(self):
        self.assertEqual(self.revisar(microsoft_ds=un_smb(firma=True, antiguo=True))["smb-antiguo"].severidad, "media")

    def test_el_directorio_ensena_su_gente(self):
        gente = [{"objectClass": ["user"], "sAMAccountName": ["hermes"], "description": ["Mensajero"], "userAccountControl": ["4194816"]},
                 {"objectClass": ["user"], "sAMAccountName": ["svc_web"], "description": ["Clave temporal: Olimpo2024!"], "servicePrincipalName": ["HTTP/web"]},
                 {"objectClass": ["user"], "sAMAccountName": ["r.thompson"], "legacyPwd": ["clk0bjVldmE="]}]
        hallazgos = self.revisar(ldap=un_directorio(gente))
        self.assertEqual(self.ficha["usuarios"]["hermes"], "Mensajero")
        self.assertEqual((hallazgos["ldap-anonimo"].severidad, hallazgos["posible-contrasena"].severidad), ("media", "alta"))
        self.assertIn("svc_web", hallazgos["posible-contrasena"].evidencia)
        self.assertIn("r.thompson", hallazgos["posible-contrasena"].evidencia)
        self.assertNotIn("Olimpo2024!", json.dumps([h.evidencia for h in hallazgos.values()]) + json.dumps(self.ficha["usuarios"]))
        self.assertIn("Olimpo2024!", (self.ctx.carpeta / "secretos.jsonl").read_text())

    def test_un_directorio_cerrado_solo_dice_como_se_llama(self):
        self.assertEqual(self.revisar(ldap=un_directorio(cerrado=True)), {})
        self.assertEqual(self.ficha["equipo"]["dominio"], "olimpo.htb")

    def test_kerberos_con_los_usuarios_que_se_sabe_que_hay(self):
        gente = [{"objectClass": ["user"], "sAMAccountName": ["hermes"]}, {"objectClass": ["user"], "sAMAccountName": ["zeus"]}]
        hallazgos = self.revisar(ldap=un_directorio(gente), kerberos_sec=un_kerberos(existen=("administrator", "zeus")))
        h = hallazgos["kerberos-sin-comprobar"]
        self.assertEqual((h.severidad, "hermes" in h.titulo), ("alta", True))
        self.assertIn("$krb5asrep$23$hermes@OLIMPO.HTB:000102030405060708090a0b0c0d0e0f$", (self.ctx.carpeta / "secretos.jsonl").read_text())
        self.assertIn("administrator", self.ficha["usuarios"])  # nadie lo dijo: contestó él que existe
        self.assertNotIn("backup", self.ficha["usuarios"])

    def test_kerberos_saca_el_dominio_de_los_nombres_del_equipo_si_el_no_lo_dice(self):
        hallazgos = self.revisar(alcance="127.0.0.1\nojo.test\n*.ojo.test", nombres=["blog.ojo.test"], kerberos_sec=un_kerberos(sin_probar=("backup",), dominio="OJO.TEST"))
        self.assertIn("backup", hallazgos["kerberos-sin-comprobar"].titulo)
        self.assertEqual(self.ficha["equipo"]["dominio"], "ojo.test")

    def test_sin_dominio_ni_nombres_kerberos_no_se_puede_mirar_y_se_dice(self):
        self.assertEqual(self.revisar(kerberos_sec=un_kerberos()), {})
        self.assertIn("Kerberos", self.ctx.estado.notas[0])

    def test_un_samba_no_se_hace_pasar_por_windows(self):
        datos = bytearray(reto("NAS"))
        i = datos.index(b"NTLMSSP\0")
        for version, sistema in ((bytes((6, 1, 0, 0)), "Samba"), (bytes((255, 255, 255, 255)), None)):
            datos[i + 48:i + 52] = version
            self.assertEqual(ntlm.leer_reto(bytes(datos)).get("sistema"), sistema)

    def test_winrm_y_el_escritorio_remoto_tambien_se_presentan(self):
        winrm = ServidorHTTP(lambda p: (401, [TEXTO, ("WWW-Authenticate", "Negotiate " + base64.b64encode(reto("WEB01")).decode())], b"") if "authorization" in {k.lower() for k in p.cabeceras} else (404, [TEXTO], b""))
        self.addCleanup(winrm.cerrar)
        self.revisar(winrm=winrm.puerto)
        self.assertEqual(self.ficha["equipo"]["nombre"], "web01.olimpo.htb")

    def un_escritorio(self, sin_cuenta: bool):
        """Uno que se presenta en cuanto se cifra. `sin_cuenta`: deja llegar a su pantalla solo con TLS."""
        cifrado = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cifrado.load_cert_chain(*certificado(carpeta_temporal(self), cn="ts01.olimpo.htb", sans=("DNS:ts01.olimpo.htb",)))

        def atender(conexion):
            pedido = struct.unpack("<I", recibir(conexion, 19)[15:])[0]
            clase, elige = (2, 2) if pedido & 2 else (2, 1) if sin_cuenta else (3, 5)
            conexion.sendall(b"\x03\0\0\x13\x0e\xd0\0\0\x12\x34\0" + struct.pack("<BBHI", clase, 0, 8, elige))
            if (clase, elige) == (2, 2):
                with cifrado.wrap_socket(conexion, server_side=True) as cifrada:
                    self.assertIn(b"NTLMSSP\0", cifrada.recv(4096))
                    cifrada.sendall(b"\x30\x82" + reto("TS01", compilacion=20348))
                    cifrada.recv(1)
        return atender

    def test_el_escritorio_remoto_dice_quien_es_y_exige_la_cuenta(self):
        self.assertEqual(self.revisar(ms_wbt_server=self.un_escritorio(sin_cuenta=False)), {})
        self.assertEqual((self.ficha["equipo"]["nombre"], self.ficha["equipo"]["dominio"]), ("ts01.olimpo.htb", "olimpo.htb"))
        self.assertEqual(self.ctx.estado.virtuales["ts01.olimpo.htb"], "127.0.0.1")

    def test_el_escritorio_remoto_que_ensena_su_pantalla_a_cualquiera(self):
        self.assertEqual({t: h.severidad for t, h in self.revisar(ms_wbt_server=self.un_escritorio(sin_cuenta=True)).items()}, {"rdp-sin-nla": "baja"})

    def test_lo_que_no_es_un_escritorio_remoto_no_da_nada(self):
        self.assertEqual(self.revisar(ms_wbt_server=lambda c: c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")), {})
        self.assertNotIn("equipo", self.ficha)

    def un_rpc(self, *adonde: str, acepta: bool = True):
        def atender(conexion):
            def mandar(clase, cuerpo):
                conexion.sendall(struct.pack("<BBBBIHHI", 5, 0, clase, 3, 0x10, 16 + len(cuerpo), 0, 1) + cuerpo)
            recibir(conexion, 72)
            mandar(12 if acepta else 13, bytes(44))
            recibir(conexion, 24)
            letras = b"".join(struct.pack("<H", 7) + f"{d}\0".encode("utf-16-le") for d in adonde) + bytes(2)
            mandar(2, bytes(20) + struct.pack("<HH", len(letras) // 2, 0) + letras)
        return atender

    def test_el_rpc_dice_todas_sus_redes(self):
        self.revisar(msrpc=self.un_rpc("DC01", "127.0.0.1", "10.10.10.5", "10.10.10.5", "dead:beef::5"))
        self.assertIn(["DC01", "10.10.10.5", "dead:beef::5"], list(self.ficha["apuntes"].values()))

    def test_un_rpc_que_no_quiere_hablar_no_da_nada(self):
        self.assertEqual(self.revisar(msrpc=self.un_rpc("DC01", acepta=False)), {})
        self.assertFalse(self.ficha.get("apuntes"))

    def test_las_carpetas_de_smbmap_y_los_ficheros_de_smbclient(self):
        tabla = "[+] IP: 127.0.0.1:445\\tName: x\\n\\tDisk      \\tPermissions\\tComment\\n\\t----      \\t-----\\t-------\\n\\tBackups      \\tREAD ONLY\\tCopias\\n\\tADMIN$      \\tNO ACCESS\\tRemote Admin\\n"
        lista = r"""  .                                   D        0  Wed Dec 30 09:43:26 2026
  leeme.txt                          AN        5  Wed Dec 30 09:43:26 2026
  De la web                           D       80  Wed Dec 30 09:43:26 2026

\De la web
  base de datos.kdbx                 AN     3072  Wed Dec 30 09:43:26 2026

\t\t148529400 blocks of size 1024. 14851044 blocks available"""
        hallazgos = self.con_programas({"smbmap": f'printf "{tabla}"', "smbclient": f"cat <<'FIN'\n{lista}\nFIN"}, microsoft_ds=un_smb(firma=True))
        self.assertEqual([(c["nombre"], c["permiso"], c["comentario"]) for c in self.ficha["carpetas"]], [("Backups", "lectura", "Copias"), ("ADMIN$", "sin acceso", "Remote Admin")])
        raiz = f"smb://127.0.0.1:{self.puertos['microsoft-ds']}/Backups"
        self.assertEqual([(f["donde"], f["tamano"]) for f in self.ctx.estado.ficheros], [(f"{raiz}/De la web/base de datos.kdbx", 3072), (f"{raiz}/leeme.txt", 5)])
        self.assertEqual({"carpeta-compartida", "fichero-delicado"}, set(hallazgos))
        self.assertIn('get "De la web\\base de datos.kdbx"', hallazgos["fichero-delicado"].reproducir)

    def test_ni_carpetas_ni_usuarios_con_trampa_ejecutan_nada_al_pegar_la_orden(self):
        carpeta, usuario = "x;touch $HOME", "her;id;mes"
        h = self.con_programas({"smbmap": f"printf '\\t{carpeta}      \\tREAD ONLY\\t\\n'"}, microsoft_ds=un_smb(firma=True))["carpeta-compartida"]
        self.assertTrue(h.reproducir.endswith(f"'//127.0.0.1/{carpeta}'"), h.reproducir)
        gente = [{"objectClass": ["user"], "sAMAccountName": [usuario]}]
        h = self.revisar(ldap=un_directorio(gente), kerberos_sec=un_kerberos(sin_probar=(usuario,)))["kerberos-sin-comprobar"]
        self.assertIn(f"GetNPUsers.py 'OLIMPO.HTB/{usuario}' ", h.reproducir)
        with mock.patch.object(ldap, "dominio", return_value="x';id;'.htb"):
            self.assertIn(shlex.quote("DC=x';id;',DC=htb"), self.revisar(ldap=un_directorio(gente))["ldap-anonimo"].reproducir)

    def test_un_nombre_de_fichero_no_puede_colar_ordenes_a_smbclient(self):
        """smbclient corta en cada «;», también entre comillas, y lo que empieza por «!» lo ejecuta en este equipo."""
        for nombre in ("x;!touch colado;.kdbx", 'x" ; !id ; ".kdbx', "x\n!id.kdbx"):
            self.assertEqual(servicio.para_smbclient(nombre), "")
            self.assertNotIn("-c", servicio._traer(f"smb://10.0.0.7/Datos/{nombre}").split())
        self.assertEqual(servicio.para_smbclient("De la web/base.kdbx", "/tmp/a"), 'get "De la web\\base.kdbx" "/tmp/a"')

    def test_un_servidor_con_trampa_ni_llena_el_disco_ni_cuelga(self):
        """Dice que el fichero ocupa 20 letras y manda sin parar. Y da nombres larguísimos de espacios, que cuestan mucho de leer."""
        aqui = carpeta_temporal(self)
        lista = "  claves.kdbx                         A       20  Tue Dec 29 10:00:00 2026\n" + ("  " + " " * 250 + "x\n") * 100
        (aqui / "lista").write_text(lista)
        copia = "f=$(printf %s \"$c\" | sed 's/.* \"\\(.*\\)\"$/\\1/')"
        cliente = f'for c; do :; done\ncase "$c" in get*) {copia}; head -c 9000000 /dev/zero > "$f"; wc -c < "$f" > {shlex.quote(str(aqui / "bajado"))};; *) cat {shlex.quote(str(aqui / "lista"))};; esac'
        antes = time.process_time()
        self.con_programas({"smbmap": "printf '\\tDatos      \\tREAD ONLY\\t\\n'", "smbclient": cliente}, microsoft_ds=un_smb(firma=True))
        self.assertLess(time.process_time() - antes, 3)
        self.assertEqual([f["donde"].rsplit("/", 1)[1] for f in self.ctx.estado.ficheros], ["claves.kdbx"])
        self.assertLessEqual(int((aqui / "bajado").read_text()), servicio.ABRIBLE)

    def test_la_gente_que_ensena_enum4linux(self):
        datos = {"users": {"500": {"username": "Administrator", "description": "Built-in"}, "1104": {"username": "ares", "description": "pass: Guerra!1"}},
                 "groups": {"513": {"groupname": "Domain Users", "type": "domain"}}, "sessions": {"sessions_possible": True, "null": True}, "policy": {"Domain password information": {"Minimum password length": 5}}}
        falso = f"while [ $# -gt 0 ]; do [ \"$1\" = -oJ ] && f=\"$2\"; shift; done; cat > \"$f.json\" <<'FIN'\n{json.dumps(datos)}\nFIN"
        hallazgos = self.con_programas({"enum4linux-ng": falso}, microsoft_ds=un_smb(firma=True))
        self.assertEqual(set(self.ficha["usuarios"]), {"Administrator", "ares"})
        self.assertEqual(set(hallazgos), {"smb-anonimo", "posible-contrasena"})

    def netexec(self, *dichos, invitado=(), ayuda="--shares --no-write-check --no-admin-check --no-progress"):
        """Contesta con el formato de NetExec 1.5 y apunta con qué lo llaman y dónde guarda sus cosas."""
        self.llamadas = carpeta_temporal(self) / "llamadas"

        def pintar(dichos):
            return "\n".join(f"{'SMB':<24} {'127.0.0.1':<15} {'445':<6} {'DC01':<16} {d}" for d in dichos)
        return f"""echo "$NXC_PATH|$*" >> {shlex.quote(str(self.llamadas))}
case "$*" in *--help*) echo "{ayuda}"; exit;; *guest*) cat <<'FIN'
{pintar(invitado)}
FIN
exit;; esac
cat <<'FIN'
[*] Initializing SMB protocol database
{pintar(dichos)}
FIN"""

    def ordenes(self):
        return [orden for _, orden in (l.split("|", 1) for l in self.llamadas.read_text().splitlines()) if "--help" not in orden]

    CARPETAS = ("[*] Enumerated shares", f"{'Share':<15} {'Permissions':<15} {'Type':<10} Remark", f"{'-----':<15} {'-----------':<15} {'----':<10} ------", f"{'ADMIN$':<15} {'':<15} {'DISKTREE':<10} READ only for admins",
                f"{'IPC$':<15} {'READ':<15} {'IPC':<10} Remote IPC", f"{'Copias de seguridad':<15} {'READ':<15} {'DISKTREE':<10} ", f"{'Mis datos':<15} {'READ,WRITE (SUBDIR)':<15} {'DISKTREE':<10} De todos")
    GENTE = (f"{'-Username-':<30}{'-Last PW Set-':<20}{'-BadPW-':<8}{'-Description-':<60}", f"{'Administrator':<30}{'2026-01-02 03:04:05':<20}{0:<8}Built-in account ", f"{'ares':<30}{'<never>':<20}{3:<8}pass: Guerra!1 ",
             "[*] Enumerated 2 local users: DC01", "[+] Enumerated local groups", "544 - Administrators", "[+] Dumping password info for domain: OLIMPO", "Minimum password length: 7", "", "Password Complexity Flags: 000000", "\tDomain Password Complex: 0", "Account Lockout Threshold: None")

    def test_lo_que_ensena_netexec_sin_cuenta(self):
        hallazgos = self.con_programas({"netexec": self.netexec("[*] Windows Server 2022 (name:DC01) (domain:olimpo.htb)", "[+] olimpo.htb\\: ", *self.CARPETAS, *self.GENTE)}, microsoft_ds=un_smb(firma=True))
        self.assertEqual({c["nombre"]: c["permiso"] for c in self.ficha["carpetas"]}, {"ADMIN$": "sin acceso", "IPC$": "lectura", "Copias de seguridad": "lectura", "Mis datos": "lectura y escritura"})
        self.assertEqual(set(self.ficha["usuarios"]), {"Administrator", "ares"})
        self.assertEqual(self.ficha["apuntes"]["Grupos"], ["Administrators"])
        self.assertIn("Minimum password length: 7", self.ficha["apuntes"]["Política de contraseñas"])
        self.assertEqual(set(hallazgos), {"smb-anonimo", "carpeta-compartida", "posible-contrasena"})
        self.assertEqual(hallazgos["carpeta-compartida"].severidad, "alta")

    def test_netexec_solo_mira_y_no_prueba_contrasenas(self):
        self.con_programas({"netexec": self.netexec("[-] olimpo.htb\\: STATUS_ACCESS_DENIED")}, microsoft_ds=un_smb(firma=True))
        lineas = [l.split("|", 1) for l in self.llamadas.read_text().splitlines()]
        self.assertEqual(len(self.ordenes()), 2)  # sin decir quién se es, y como invitado
        for casa, orden in lineas:
            self.assertTrue(orden.startswith("smb "))
            self.assertNotRegex(orden, r"--(?:rid-brute|sam|lsa|ntds|dpapi|laps|put-file|get-file|file-write-check|taskkill|spider)|(?:^| )-[xXMH](?: |$)")
            self.assertFalse(Path(casa).exists())  # lo que guarda se borra: no toca la carpeta de quien lo usa
            self.assertNotEqual(casa, str(Path.home() / ".nxc"))

    def test_netexec_nunca_deja_ficheros_en_las_carpetas(self):
        """Hasta la 1.5 crea uno en cada carpeta para ver si puede, salvo con --no-write-check. En las nuevas solo si se le pide."""
        for ayuda, van in (("--shares --no-write-check", (True, True)), ("--shares --file-write-check", (True, False)), ("--shares", (False, False))):
            with self.subTest(ayuda):
                self.con_programas({"netexec": self.netexec("[-] nada", ayuda=ayuda)}, microsoft_ds=un_smb(firma=True))
                for orden in self.ordenes():
                    self.assertEqual(("--shares" in orden, "--no-write-check" in orden), van)
                self.assertEqual(any("netexec" in n for n in self.ctx.estado.notas), not van[0])

    def test_el_invitado_completa_lo_que_no_se_ve_sin_cuenta(self):
        cerradas = [c.replace("READ,WRITE (SUBDIR)", " " * 15).replace("READ           ", " " * 15) for c in self.CARPETAS]
        hallazgos = self.con_programas({"netexec": self.netexec(*cerradas, *self.GENTE[6:], invitado=self.CARPETAS)}, microsoft_ds=un_smb(firma=True))
        self.assertEqual({c["nombre"]: c["permiso"] for c in self.ficha["carpetas"]}["Mis datos"], "lectura y escritura")
        self.assertIn("invitado", hallazgos["carpeta-compartida"].descripcion)
        self.assertIn("Minimum password length: 7", self.ficha["apuntes"]["Política de contraseñas"])

    def test_lo_que_ya_han_dicho_otros_no_se_repite(self):
        smbmap = "printf '\\tCopias      \\tREAD ONLY\\t\\n'"
        self.con_programas({"smbmap": smbmap, "netexec": self.netexec(*self.CARPETAS)}, microsoft_ds=un_smb(firma=True))
        self.assertEqual([h.parametro for h in self.ctx.estado.hallazgos.values() if h.tipo == "carpeta-compartida"], ["smbmap"])

    def test_si_netexec_esta_roto_se_dice(self):
        roto = "echo \"  File 'smb.py', line 9\nModuleNotFoundError: No module named 'nxc.helpers.path'\" >&2; exit 1"
        self.con_programas({"netexec": roto}, microsoft_ds=un_smb(firma=True))
        self.assertTrue(any("netexec" in n and "nxc.helpers.path" in n for n in self.ctx.estado.notas), self.ctx.estado.notas)

    def con_programas(self, programas, **puertos):
        """Pone en el PATH estos programas de mentira, y ninguno más de los que usa la fase."""
        carpeta = carpeta_temporal(self)
        for nombre, guion in programas.items():
            (carpeta / nombre).write_text(f"#!/bin/sh\n{guion}\n")
            (carpeta / nombre).chmod(0o755)
        with mock.patch.object(externas, "instalada", lambda n: str(carpeta / n) if n in programas else ""), mock.patch.dict(os.environ, PATH=f"{carpeta}:{os.environ['PATH']}"):
            return self.revisar(opciones={"externas": True}, **puertos)


class Correo(ConServicios):
    def un_correo(self, existen=(), a_todo="550 no", reenvia=False, moderno=True):
        self.dicho = []

        def contestar(orden, resto):
            if orden == "EHLO":
                return "250-mail.olimpo.htb\r\n250-SIZE 1000\r\n250 HELP" if moderno else "502 eso no lo entiendo"
            if orden == "VRFY":
                return "252 puede" if resto in existen else a_todo
            return "554 aquí no se reenvía" if orden == "RCPT" and not reenvia else "250 vale"

        def atender(conexion):
            conexion.sendall(b"220 mail.olimpo.htb ESMTP\r\n")
            with conexion.makefile("rb") as leer:
                for linea in leer:
                    orden, _, resto = linea.decode().strip().partition(" ")
                    self.dicho.append(orden)
                    conexion.sendall(contestar(orden, resto).encode() + b"\r\n")
        return atender

    def test_dice_que_usuarios_hay_y_reenvia_lo_de_cualquiera(self):
        hallazgos = self.revisar(smtp=self.un_correo(existen=("root", "admin"), reenvia=True))
        self.assertEqual({t: h.severidad for t, h in hallazgos.items()}, {"usuarios-a-la-vista": "baja", "correo-abierto": "media"})
        self.assertIn("admin", self.ficha["usuarios"])
        self.assertNotIn("backup", self.ficha["usuarios"])
        self.assertEqual(self.ctx.estado.virtuales["mail.olimpo.htb"], "127.0.0.1")
        self.assertNotIn("DATA", self.dicho)  # nunca llega a mandar un correo

    def test_uno_bien_puesto_no_da_nada(self):
        self.assertEqual(self.revisar(smtp=self.un_correo()), {})

    def test_si_dice_que_si_a_todos_no_se_sabe_quien_hay(self):
        self.assertEqual(self.revisar(smtp=self.un_correo(a_todo="252 a saber")), {})
        self.assertFalse(self.ficha.get("usuarios"))

    def test_uno_antiguo_tambien_vale(self):
        self.assertIn("correo-abierto", self.revisar(submission=self.un_correo(reenvia=True, moderno=False)))
        self.assertIn("HELO", self.dicho)


class Certificados(ConServicios):
    def test_los_nombres_que_lleva_escritos_el_de_un_servicio_cifrado(self):
        cifrado = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cifrado.load_cert_chain(*certificado(carpeta_temporal(self), cn="mail.olimpo.htb", sans=("DNS:mail.olimpo.htb", "DNS:*.olimpo.htb", "DNS:imap.olimpo.htb")))
        s = ServidorTCP(lambda c: c.recv(1), tls=cifrado)
        self.addCleanup(s.cerrar)
        with mock.patch.object(servicios, "CIFRADOS", {s.puerto}):
            self.assertEqual(self.revisar(imaps=s.puerto), {})
        self.assertLessEqual({"mail.olimpo.htb", "imap.olimpo.htb"}, self.ctx.estado.subdominios.keys())

    def test_si_al_final_no_va_cifrado_no_pasa_nada(self):
        s = ServidorTCP(lambda c: c.sendall(b"* OK listo\r\n"))
        self.addCleanup(s.cerrar)
        with mock.patch.object(servicios, "CIFRADOS", {s.puerto}):
            self.assertEqual(self.revisar(imap=s.puerto), {})


class SuPropioDNS(ConServicios):
    ZONA = [("olimpo.htb", "SOA", "dc01.olimpo.htb admin.olimpo.htb 1 2 3 4 5"), ("olimpo.htb", "A", "127.0.0.1"), ("intranet.olimpo.htb", "A", "127.0.0.1"),
            ("nombre-raro.olimpo.htb", "A", "127.0.0.1"), ("vpn.olimpo.htb", "A", "10.9.9.9")]
    SUYOS = ("olimpo.htb", "*.olimpo.htb")

    def test_ensena_nombres_que_no_estan_en_el_dns_de_todos(self):
        with ServidorDNS(self.ZONA) as suyo:
            self.revisar(virtuales=self.SUYOS, domain=suyo.puerto)
        self.assertIn("intranet.olimpo.htb", self.ctx.estado.subdominios)
        self.assertNotIn("nombre-raro.olimpo.htb", self.ctx.estado.subdominios)
        self.assertEqual(self.ficha["apuntes"], {"Su DNS conoce además": ["vpn.olimpo.htb: 10.9.9.9"]})  # es otro equipo: se cuenta y no se toca

    def test_si_entrega_la_zona_entera_salen_todos(self):
        with ServidorDNS(self.ZONA, axfr=True) as suyo:
            self.assertIn("transferencia-de-zona", self.revisar(virtuales=self.SUYOS, domain=suyo.puerto))
        self.assertIn("nombre-raro.olimpo.htb", self.ctx.estado.subdominios)

    def test_no_se_repite_con_la_misma_zona_y_se_vuelve_con_una_nueva(self):
        with ServidorDNS([*self.ZONA, ("delfos.htb", "A", "127.0.0.1"), ("correo.delfos.htb", "A", "127.0.0.1")]) as suyo:
            self.revisar(virtuales=self.SUYOS, domain=suyo.puerto)
            self.assertEqual(servicios.preguntar_a_su_dns(self.ctx), 0)
            self.ctx.estado.virtuales |= {"delfos.htb": "127.0.0.1", "*.delfos.htb": "127.0.0.1"}  # la web lo ha contado después
            self.assertGreater(servicios.preguntar_a_su_dns(self.ctx), 0)
        self.assertIn("correo.delfos.htb", self.ctx.estado.subdominios)


class Snmp(ConServicios):
    def test_programas_con_su_contrasena_en_los_argumentos(self):
        arbol = {"1.3.6.1.2.1.25.4.2.1.5.900": "-u root -pOlimpo2024! --host db", "1.3.6.1.2.1.25.4.2.1.5.901": "-D", "1.3.6.1.4.1.77.1.2.25.1.1.4": "zeus"}
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        self.addCleanup(s.close)

        def bucle():
            clave = lambda o: [int(x) for x in o.split(".")]
            while True:
                try:
                    datos, quien = s.recvfrom(4000)
                except OSError:
                    return
                version, comunidad, (_, pedido) = ber.hijos(ber.leer(datos)[1])
                partes = ber.hijos(pedido)
                desde = ber.a_oid(ber.hijos(ber.hijos(partes[3][1])[0][1])[0][1])
                siguientes = sorted((o for o in arbol if clave(o) > clave(desde)), key=clave)[:2]
                valores = [ber.secuencia(ber.oid(o), ber.octetos(arbol[o])) for o in siguientes] or [ber.secuencia(ber.oid("1.4"), ber.tlv(0x82, b""))]
                s.sendto(ber.secuencia(ber.entero(1), ber.tlv(4, comunidad[1]), ber.secuencia(ber.tlv(2, partes[0][1]), ber.entero(0), ber.entero(0), ber.secuencia(*valores), etiqueta=0xA2)), quien)
        threading.Thread(target=bucle, daemon=True).start()
        hallazgos = self.revisar(udp={str(s.getsockname()[1]): {"servicio": "snmp", "producto": "", "version": "v2c", "saludo": "", "comunidad": "public"}})
        self.assertIn("posible-contrasena", hallazgos)
        self.assertEqual(list(self.ficha["usuarios"]), ["zeus"])
        self.assertEqual(self.ficha["apuntes"]["SNMP: argumentos de los programas"][1], "-D")
        self.assertNotIn("Olimpo2024!", json.dumps(self.ficha))


class Sospechosos(unittest.TestCase):
    def test_por_el_nombre(self):
        for ruta in ("a/claves.kdbx", "Users/x/.ssh/id_rsa", "contraseñas.txt", "Policies/{1}/Machine/Preferences/Groups/Groups.xml", "web.config", "db.sql.gz", "Unattend.xml",
                     "passwords.xlsx", "backup_2024.zip", ".env", "server.pfx", "NTDS.dit", "vpn/oficina.ovpn"):
            with self.subTest(ruta):
                self.assertTrue(sospecha(ruta))
        for ruta in ("logo.png", "index.html", "leeme.txt", "clavel.jpg", "compass.css", "Program Files/x/uninstall.log"):
            with self.subTest(ruta):
                self.assertFalse(sospecha(ruta))


if __name__ == "__main__":
    unittest.main()
