"""Los 65 535 puertos de un equipo, y las preguntas por UDP."""

import socket
import struct
import threading
import time
import unittest
from unittest import mock

from ojodedios import barrido
from ojodedios.fases import puertos, udp
from ojodedios.motor import Opciones
from ojodedios.protocolos import ber
from ojodedios.ritmo import Cancelado, Ritmo
from tests.objetivo import Objetivo, contexto


class ConPuertos(unittest.TestCase):
    def abrir(self, cuantos=1):
        escuchas = [socket.create_server(("127.0.0.1", 0)) for _ in range(cuantos)]
        for e in escuchas:
            self.addCleanup(e.close)
        return sorted(e.getsockname()[1] for e in escuchas)

    def barrer(self, lista, ritmo=100_000, **opciones):
        return barrido.barrer("127.0.0.1", lista, Ritmo(ritmo), threading.Event(), **opciones)


class Barrido(ConPuertos):
    def test_encuentra_los_abiertos_y_cuenta_el_resto(self):
        abiertos = self.abrir(3)
        r = self.barrer([*abiertos, 1, 2, 3])
        self.assertEqual((r.abiertos, r.cerrados, r.callados), (abiertos, 3, 0))

    def test_no_pasa_del_ritmo(self):
        inicio = time.monotonic()
        self.barrer(range(1, 101), ritmo=200)
        self.assertGreater(time.monotonic() - inicio, 0.45)

    def test_dice_por_donde_va_y_se_puede_parar(self):
        pasos, parar = [], threading.Event()

        def paso(hechos):
            pasos.append(hechos)
            parar.set()
        with self.assertRaises(Cancelado):
            barrido.barrer("127.0.0.1", range(1, 5000), Ritmo(500), parar, al_avanzar=paso)
        self.assertLess(pasos[-1], 1000)

    def test_los_que_callan_se_prueban_dos_veces_si_el_equipo_esta_vivo(self):
        """Un paquete perdido por la VPN no puede esconder un puerto. Un cortafuegos que calla en todos, en cambio, no merece otra vuelta."""
        for vivos, veces in (([1, 2, 3], 2), ([], 1)):
            with self.subTest(vivos):
                probados = []

                class Mudo(barrido.Vuelo):
                    def __init__(self, ip, puerto):
                        probados.append(puerto)
                        super().__init__(ip, puerto)
                        self.mudo = puerto not in vivos

                    def estado(self):
                        return None if self.mudo else super().estado()
                with mock.patch.object(barrido, "Vuelo", Mudo):
                    r = self.barrer([*vivos, 4], espera=0.2)
                self.assertEqual((probados.count(4), r.callados, r.cerrados), (veces, 1, len(vivos)))

    def test_una_conexion_consigo_misma_no_es_un_puerto_abierto(self):
        """Al mirar la propia máquina, el sistema puede dar a la conexión el mismo puerto al que llama."""
        vuelo = barrido.Vuelo("127.0.0.1", *self.abrir())
        vuelo.enchufe.close()
        vuelo.enchufe = socket.socket()
        self.addCleanup(vuelo.enchufe.close)
        vuelo.enchufe.bind(("127.0.0.1", 0))
        vuelo.enchufe.connect(vuelo.enchufe.getsockname())
        self.assertFalse(vuelo.estado())

    def test_si_dice_que_si_a_todo_no_se_le_cree(self):
        class Facil(barrido.Vuelo):
            def estado(self):
                return True
        with mock.patch.object(barrido, "Vuelo", Facil):
            r = self.barrer(range(1, 20_000), espera=0.2)
        self.assertTrue(r.fingidos)
        self.assertLess(len(r.abiertos), 5000)


class TodosLosPuertos(ConPuertos):
    def escanear(self, alcance="127.0.0.1", **opciones):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o, alcance=alcance, ritmo=5000, **opciones)
        with mock.patch.object(puertos, "TOTAL", 40_000), mock.patch.object(udp, "mirar"):
            puertos.ejecutar(ctx)
        return ctx

    def test_encuentra_uno_fuera_de_los_habituales(self):
        with socket.create_server(("127.0.0.1", 33_123)) as _:
            self.assertNotIn("33123", self.escanear().estado.ips["127.0.0.1"]["puertos"])
            ctx = self.escanear(puertos="todos")
            self.assertIn("33123", ctx.estado.ips["127.0.0.1"]["puertos"])
            self.assertNotIn("33123", self.escanear("127.0.0.1\n!127.0.0.1:33123", puertos="todos").estado.ips["127.0.0.1"]["puertos"])

    def test_en_profundo_solo_si_son_pocos_equipos(self):
        for opciones, equipos, todos in ((Opciones(modo="profundo"), 8, True), (Opciones(modo="profundo"), 9, False), (Opciones(), 1, False), (Opciones(puertos="todos"), 50, True)):
            with self.subTest(opciones.modo, equipos=equipos):
                self.assertEqual(puertos.todos_los_puertos(opciones, equipos), todos)


class Ber(unittest.TestCase):
    def test_escribe_y_lee(self):
        for n in (0, 1, 127, 128, 255, 256, 65535, 2**31 - 1, -1, -129):
            with self.subTest(n):
                self.assertEqual(ber.a_entero(ber.leer(ber.entero(n))[1]), n)
        self.assertEqual(ber.oid("1.3.6.1.2.1.1.1.0"), bytes.fromhex("06082b06010201010100"))
        self.assertEqual(ber.a_oid(bytes.fromhex("2b0601040181375902010101")), "1.3.6.1.4.1.183.89.2.1.1.1")
        largo = ber.octetos(b"x" * 300)
        self.assertEqual(largo[:4], b"\x04\x82\x01\x2c")
        self.assertEqual(ber.leer(largo)[1], b"x" * 300)
        self.assertEqual([e for e, _ in ber.hijos(ber.leer(ber.secuencia(ber.entero(1), ber.octetos(b"a")))[1])], [2, 4])

    def test_lo_cortado_o_inventado_no_lo_rompe(self):
        for datos in (b"", b"\x30", b"\x30\x05\x01", b"\x30\x84\xff\xff\xff\xff", b"\x30\x80\x00"):
            with self.subTest(datos):
                with self.assertRaises(ValueError):
                    ber.leer(datos)


class Udp(unittest.TestCase):
    """Un servicio UDP solo se da por bueno si contesta en su idioma."""

    def servidor(self, responder, desde_otro_puerto=False):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        self.addCleanup(s.close)

        def bucle():
            while True:
                try:
                    datos, quien = s.recvfrom(4096)
                except OSError:
                    return
                if (respuesta := responder(datos)) is not None:
                    if desde_otro_puerto:
                        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as otro:
                            otro.sendto(respuesta, quien)
                    else:
                        s.sendto(respuesta, quien)
        threading.Thread(target=bucle, daemon=True).start()
        return s.getsockname()[1]

    def preguntar(self, servicio, responder, alcance="127.0.0.1", **opciones):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o, alcance=alcance)
        puerto = self.servidor(responder, **opciones)
        pregunta = next(p for p in udp.PREGUNTAS if p.servicio == servicio)
        with mock.patch.object(udp, "PREGUNTAS", [udp.Pregunta(puerto, pregunta.servicio, pregunta.envio, pregunta.leer)]), mock.patch.object(udp, "ESPERA", 0.3):
            ctx.estado.ips["127.0.0.1"] = {"nombres": [], "puertos": {}, "proveedor": ""}
            udp.mirar(ctx, {"127.0.0.1": ["127.0.0.1"]})
        return ctx.estado.ips["127.0.0.1"].get("udp", {}).get(str(puerto)), ctx

    @staticmethod
    def snmp(comunidad=b"public", texto=b"Linux olimpo 5.15"):
        def responder(datos):
            partes = ber.hijos(ber.leer(datos)[1])
            if ber.a_entero(partes[0][1]) == 3 or partes[1][1] != comunidad:
                return None
            peticion = ber.hijos(partes[2][1])
            nombre = ber.hijos(ber.hijos(peticion[3][1])[0][1])[0][1]
            return ber.secuencia(ber.entero(1), ber.octetos(comunidad), ber.secuencia(
                ber.tlv(2, peticion[0][1]), ber.entero(0), ber.entero(0), ber.secuencia(ber.secuencia(ber.tlv(6, nombre), ber.octetos(texto))), etiqueta=0xA2))
        return responder

    def test_snmp_que_atiende_a_la_palabra_public(self):
        ficha, ctx = self.preguntar("snmp", self.snmp())
        self.assertEqual((ficha["servicio"], ficha["saludo"]), ("snmp", "Linux olimpo 5.15"))
        h, = ctx.estado.hallazgos.values()
        self.assertEqual((h.tipo, h.severidad, h.confianza), ("servicio-sin-autenticar", "media", "confirmada"))
        self.assertIn("snmpwalk -v2c -c public", h.reproducir)

    def test_snmp_que_solo_se_deja_ver(self):
        def responder(datos):
            partes = ber.hijos(ber.leer(datos)[1])
            return ber.secuencia(ber.entero(3), ber.tlv(0x30, partes[1][1]), ber.octetos(b""), ber.secuencia(ber.octetos(b""), ber.octetos(b""), ber.tlv(0xA8, b""))) if ber.a_entero(partes[0][1]) == 3 else None
        ficha, ctx = self.preguntar("snmp", responder)
        self.assertEqual((ficha["servicio"], len(ctx.estado.hallazgos)), ("snmp", 0))

    def test_tftp_contesta_desde_otro_puerto(self):
        ficha, ctx = self.preguntar("tftp", lambda d: b"\0\5\0\1File not found\0", desde_otro_puerto=True)
        self.assertEqual((ficha["servicio"], ficha["saludo"]), ("tftp", "File not found"))
        self.assertEqual([h.tipo for h in ctx.estado.hallazgos.values()], ["servicio-expuesto"])

    def test_netbios_dice_como_se_llama_el_equipo(self):
        def responder(datos):
            nombre = lambda n, sufijo, grupo: n.ljust(15).encode() + bytes([sufijo]) + (b"\x84\0" if grupo else b"\x04\0")
            nombres = [nombre("DC01", 0, False), nombre("OLIMPO", 0, True), nombre("DC01", 0x20, False)]
            return datos[:2] + b"\x84\0\0\0\0\1\0\0\0\0" + datos[12:46] + b"\0\x21\0\1\0\0\0\0\0\x50" + bytes([len(nombres)]) + b"".join(nombres) + b"\0\x15\x5d\1\2\3" + b"\0" * 40
        ficha, _ = self.preguntar("netbios", responder)
        self.assertEqual(ficha["saludo"], "equipo DC01, grupo o dominio OLIMPO")

    def test_cada_uno_se_entiende_en_su_idioma(self):
        def ike_agresivo(datos):
            if datos[18] != 4:
                return None
            cargas = [(1, datos[32:84]), (5, b"\x03\x11\x01\xf4ike@olimpo.htb"), (8, b"h" * 20)]
            cuerpo = b"".join(struct.pack(">BBH", cargas[i + 1][0] if i < 2 else 0, 0, len(c) + 4) + c for i, (_, c) in enumerate(cargas))
            return datos[:8] + b"RespondE" + bytes([1, 0x10, 4, 0]) + bytes(4) + struct.pack(">I", 28 + len(cuerpo)) + cuerpo
        directorio = ber.secuencia(ber.entero(1), ber.secuencia(ber.octetos(b""), ber.secuencia(*(
            ber.secuencia(ber.octetos(k), ber.secuencia(ber.octetos(v), etiqueta=0x31)) for k, v in {"dnsHostName": "dc01.olimpo.htb", "defaultNamingContext": "DC=olimpo,DC=htb"}.items())), etiqueta=0x64))
        rpc_ = lambda d: d[:4] + struct.pack(">5I", 1, 0, 0, 0, 0) + struct.pack(">10I", 1, 100_003, 3, 6, 2049, 1, 100_005, 3, 17, 20048) + bytes(4)
        hora = lambda d: b"\x24\x02" + bytes(22) + d[40:48] + bytes(8) + struct.pack(">I", int(time.time()) + 2_208_988_800 + 25_200) + bytes(4)
        casos = {
            "ike": (ike_agresivo, "modo agresivo, se presenta como ike@olimpo.htb", ["vpn-modo-agresivo"]),
            "ipmi": (lambda d: bytes.fromhex("0600ff0700000000000000000010811c6320003800018000020000000000"), "", ["servicio-expuesto"]),
            "mssql-browser": (lambda d: b"\5\x60\0ServerName;SQL01;InstanceName;SQLEXPRESS;IsClustered;No;Version;15.0.2000.5;tcp;49721;;", "SQL01\\SQLEXPRESS en el puerto 49721", []),
            "cldap": (lambda d: directorio, "dc01.olimpo.htb", []),
            "rpcbind": (rpc_, "mountd, nfs", []),
            "ntp": (hora, "estrato 2, su reloj va 7 h adelantado", []),
            "memcached": (lambda d: d[:8] + b"VERSION 1.6.9\r\n", "", ["servicio-sin-autenticar"]),
            "sip": (lambda d: b"SIP/2.0 200 OK\r\nServer: Asterisk PBX 16.2\r\n\r\n", "SIP/2.0 200 OK", []),
            "dns": (lambda d: d[:2] + b"\x84\0\0\1\0\1\0\0\0\0" + d[12:] + b"\xc0\x0c\0\x10\0\3\0\0\0\0\0\x08\x079.18.30", "", []),
            "openvpn": (lambda d: b"\x40" + b"servidor" + b"\1\0\0\0\0" + d[1:9] + bytes(4), "", []),
            "coap": (lambda d: b"\x60\x45" + d[2:4] + b"\xc1\x28\xff</sensor>", "</sensor>", []),
            "ssdp": (lambda d: b"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nLOCATION: http://x/d.xml\r\nSERVER: Linux UPnP/1.0 MiniUPnPd/2.1\r\n\r\n", "http://x/d.xml", [])}
        for servicio, (responder, saludo, tipos) in casos.items():
            with self.subTest(servicio):
                ficha, ctx = self.preguntar(servicio, responder)
                self.assertEqual((ficha["saludo"], [h.tipo for h in ctx.estado.hallazgos.values()]), (saludo, tipos))
                self.assertIn(servicio, ficha["servicio"])

    def test_quien_no_habla_su_idioma_no_cuenta(self):
        for titulo, responder in {"otra cosa": lambda d: b"HTTP/1.1 400 Bad Request\r\n\r\n", "un eco": lambda d: d, "ceros": lambda d: bytes(80), "casi": lambda d: d + b"\0"}.items():
            with self.subTest(titulo):
                o = Objetivo()
                self.addCleanup(o.cerrar)
                ctx = contexto(self, o, alcance="127.0.0.1")
                ctx.estado.ips["127.0.0.1"] = {"nombres": [], "puertos": {}, "proveedor": ""}
                con_puerto = [udp.Pregunta(self.servidor(responder), p.servicio, p.envio, p.leer) for p in udp.PREGUNTAS]
                with mock.patch.object(udp, "PREGUNTAS", con_puerto), mock.patch.object(udp, "ESPERA", 0.3):
                    udp.mirar(ctx, {"127.0.0.1": ["127.0.0.1"]})
                self.assertEqual({f["servicio"] for f in ctx.estado.ips["127.0.0.1"].get("udp", {}).values()}, set())

    def test_no_pregunta_donde_el_alcance_no_deja(self):
        vistos = []
        self.preguntar("tftp", lambda d: vistos.append(d), alcance="127.0.0.1:1")
        self.assertEqual(vistos, [])


if __name__ == "__main__":
    unittest.main()
