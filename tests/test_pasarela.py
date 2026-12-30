import http.client
import socket
import ssl
import threading
import time
import unittest
from contextlib import suppress

from ojodedios.dns import Resolutor
from ojodedios.pasarela import Pasarela
from tests.laboratorio import ProxyConnect, carpeta_temporal, certificado, por_socks
from tests.test_red import ConServidor

PERMITIDO, PROHIBIDO, SIN_CONEXION = 0, 2, 5


class ConPasarela(ConServidor):
    def abrir(self, alcance="ojo.test\n127.0.0.1", hosts=None, ajenos=(), **opciones):
        cliente = self.cliente(alcance, **opciones)
        cliente.resolutor.hosts = {**cliente.resolutor.hosts, **(hosts or {})}
        pasarela = Pasarela(cliente, ajenos)
        self.addCleanup(pasarela.cerrar)
        return pasarela

    def web(self):
        return self.servir(lambda p: (200, [], b"hola"))

    def llegar(self, pasarela, host, puerto):
        """(código SOCKS, cuerpo que devuelve la web de destino)"""
        codigo, conexion = por_socks(pasarela.proxy, host, puerto)
        with conexion:
            if codigo:
                return codigo, b""
            peticion = http.client.HTTPConnection(host, puerto)
            peticion.sock = conexion
            peticion.request("GET", "/")
            return codigo, peticion.getresponse().read()


class Proxy(ConPasarela):
    def test_lleva_a_lo_que_esta_en_el_alcance(self):
        web, p = self.web(), self.abrir()
        for host in ("ojo.test", "OJO.test.", "127.0.0.1"):
            with self.subTest(host):
                self.assertEqual(self.llegar(p, host, web.puerto), (PERMITIDO, b"hola"))
        self.assertEqual((p.conexiones, p.rechazos), (3, set()))

    def test_rechaza_lo_demas_sin_conectarse(self):
        web, p = self.web(), self.abrir()
        for host in ("fuera.test", "no-existe.test", "127.0.0.2", "8.8.8.8", "::1", "", "a b"):
            with self.subTest(host):
                self.assertEqual(self.llegar(p, host, web.puerto)[0], PROHIBIDO)
        self.assertEqual((web.peticiones, p.conexiones), ([], 0))
        self.assertIn(f"fuera.test:{web.puerto}", p.rechazos)

    def test_un_nombre_solo_llega_a_sus_ip_permitidas(self):
        web, p = self.web(), self.abrir(hosts={"ojo.test": ["127.0.0.2", "127.0.0.1"]})
        self.assertEqual(self.llegar(p, "ojo.test", web.puerto), (PERMITIDO, b"hola"))

    def test_un_nombre_no_abre_la_puerta_a_la_red_interna(self):
        web, p = self.web(), self.abrir("ojo.test")
        self.assertEqual(self.llegar(p, "ojo.test", web.puerto)[0], PROHIBIDO)

    def test_respeta_los_puertos_vetados(self):
        web = self.web()
        for alcance in (f"ojo.test\n127.0.0.1\n!127.0.0.1:{web.puerto}", f"ojo.test\n!ojo.test:{web.puerto}\nhttp://127.0.0.1:9"):
            for host in ("ojo.test", "127.0.0.1"):
                with self.subTest(alcance=alcance, host=host):
                    self.assertEqual(self.llegar(self.abrir(alcance), host, web.puerto)[0], PROHIBIDO)

    def test_no_lleva_a_sitios_con_rutas_vetadas_porque_no_las_ve(self):
        web, p = self.web(), self.abrir("ojo.test\nwww.ojo.test\n127.0.0.1\n!ojo.test/salir")
        self.assertEqual(self.llegar(p, "ojo.test", web.puerto)[0], PROHIBIDO)
        self.assertEqual(self.llegar(p, "www.ojo.test", web.puerto)[0], PERMITIDO)

    def test_una_ip_vale_si_es_la_de_un_nombre_permitido_en_ese_puerto(self):
        p = self.abrir("https://www.acme.com", hosts={"www.acme.com": ["93.184.216.34"]})
        self.assertEqual(p.destinos("93.184.216.34", 443), [])
        Resolutor([p.dns], intentos=1, hosts={}).ips("www.acme.com")  # quien pregunta es quien luego se conecta
        self.assertEqual(p.destinos("93.184.216.34", 443), ["93.184.216.34"])
        self.assertEqual(p.destinos("93.184.216.34", 22), [])
        self.assertEqual(p.destinos("93.184.216.35", 443), [])

    def test_los_nombres_que_no_estan_en_el_dns_van_a_su_ip(self):
        web, p = self.web(), self.abrir("127.0.0.1")
        p.cliente.alcance.virtuales = {"cohorte.prueba": "127.0.0.1"}
        self.assertEqual(self.llegar(p, "cohorte.prueba", web.puerto), (PERMITIDO, b"hola"))
        self.assertEqual(self.llegar(p, "otra.prueba", web.puerto)[0], PROHIBIDO)

    def test_servidores_ajenos_solo_los_que_se_digan_y_nunca_en_la_red_interna(self):
        hosts = {"oast.prueba": ["93.184.216.34", "10.0.0.1"]}
        self.assertEqual(self.abrir(hosts=hosts).destinos("oast.prueba", 443), [])
        self.assertEqual(self.abrir(hosts=hosts, ajenos=["oast.prueba"]).destinos("oast.prueba", 443), ["93.184.216.34"])

    def test_dice_que_no_hay_nadie_cuando_no_lo_hay(self):
        with socket.create_server(("127.0.0.1", 0)) as s:
            cerrado = s.getsockname()[1]
        self.assertEqual(self.llegar(self.abrir(), "ojo.test", cerrado)[0], SIN_CONEXION)

    def test_solo_admite_conexiones_tcp(self):
        web, p = self.web(), self.abrir()
        for orden in (2, 3):
            codigo, conexion = por_socks(p.proxy, "ojo.test", web.puerto, orden=orden)
            conexion.close()
            self.assertEqual(codigo, PROHIBIDO)

    def test_aguanta_a_quien_no_habla_socks(self):
        web, p = self.web(), self.abrir()
        for basura in (b"GET / HTTP/1.1\r\n\r\n", b"\5", b"\4\1\0\0"):
            with socket.create_connection(("127.0.0.1", int(p.proxy.rsplit(":", 1)[1])), 2) as c:
                c.sendall(basura)
                with suppress(OSError):  # puede que ya haya cortado
                    c.shutdown(socket.SHUT_WR)
                try:
                    self.assertEqual(c.recv(10), b"")
                except ConnectionResetError:
                    pass  # cortar en seco también vale; quedarse callada, no
        self.assertEqual(self.llegar(p, "ojo.test", web.puerto)[0], PERMITIDO)

    def test_transporta_mucho_en_los_dos_sentidos(self):
        web = self.servir(lambda q: (200, [], q.cuerpo[::-1]))
        datos = bytes(range(256)) * 8000
        codigo, conexion = por_socks(self.abrir().proxy, "ojo.test", web.puerto)
        with conexion:
            peticion = http.client.HTTPConnection("ojo.test", web.puerto)
            peticion.sock = conexion
            peticion.request("POST", "/", datos)
            self.assertEqual(peticion.getresponse().read(), datos[::-1])

    def test_sale_por_el_proxy_del_usuario(self):
        web = self.web()
        proxy = ProxyConnect()
        self.addCleanup(proxy.cerrar)
        p = self.abrir(proxy=f"http://127.0.0.1:{proxy.puerto}")
        self.assertEqual(self.llegar(p, "ojo.test", web.puerto), (PERMITIDO, b"hola"))
        self.assertEqual(proxy.pedidos, [f"ojo.test:{web.puerto}"])

    def test_al_cerrar_corta_lo_que_quede(self):
        web, p = self.web(), self.abrir()
        _, conexion = por_socks(p.proxy, "ojo.test", web.puerto)
        with conexion:
            inicio = time.monotonic()
            p.cerrar()
            conexion.settimeout(2)
            self.assertEqual(conexion.recv(10), b"")
            self.assertLess(time.monotonic() - inicio, 1)
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", int(p.proxy.rsplit(":", 1)[1])), 1).close()


class PoneElCifrado(ConPasarela):
    """Algunas plantillas de nuclei hablan http a pelo aunque el sitio sea https. Sin ayuda, el fallo se les escapa."""

    def setUp(self):
        self.pedidos_por_nombre = []
        cert = certificado(carpeta_temporal(self))
        self.web = self.servir(lambda p: (200, [("Connection", "close")], p.host.encode()), tls=cert)
        self.web.servidor.socket.context.sni_callback = lambda _, nombre, __: self.pedidos_por_nombre.append(nombre)

    def pasar(self, cifrados=True, alcance="ojo.test\n127.0.0.1"):
        p = self.abrir(alcance)
        p.cifrados = {("127.0.0.1", self.web.puerto)} if cifrados else set()
        return p

    def hablar(self, pasarela, texto, host="127.0.0.1"):
        codigo, conexion = por_socks(pasarela.proxy, host, self.web.puerto)
        self.assertEqual(codigo, PERMITIDO)
        with conexion:
            conexion.settimeout(5)
            conexion.sendall(texto)
            recibido = b""
            with suppress(OSError):
                while trozo := conexion.recv(4096):
                    recibido += trozo
            return recibido

    def test_quien_habla_http_a_pelo_con_un_sitio_https_obtiene_respuesta(self):
        respuesta = self.hablar(self.pasar(), b"GET / HTTP/1.1\r\nHost: ojo.test\r\n\r\n")
        self.assertIn(b"200", respuesta.split(b"\r\n")[0])
        self.assertTrue(respuesta.endswith(b"ojo.test"))
        self.assertEqual(self.pedidos_por_nombre, ["ojo.test"])  # el servidor sabe a quién se busca

    def test_no_dice_nombres_que_no_esten_en_el_alcance(self):
        self.hablar(self.pasar(), b"GET / HTTP/1.1\r\nHost: ajeno.example\r\n\r\n")
        self.assertEqual(self.pedidos_por_nombre, [None])

    def test_lo_que_ya_viene_cifrado_pasa_tal_cual(self):
        codigo, conexion = por_socks(self.pasar().proxy, "ojo.test", self.web.puerto)
        contexto = ssl._create_unverified_context()
        with contexto.wrap_socket(conexion, server_hostname="ojo.test") as segura:
            segura.sendall(b"GET / HTTP/1.1\r\nHost: ojo.test\r\n\r\n")
            self.assertIn(b"200", segura.recv(4096))

    def test_solo_donde_se_sabe_que_hay_https(self):
        self.assertNotIn(b"200", self.hablar(self.pasar(cifrados=False), b"GET / HTTP/1.1\r\nHost: ojo.test\r\n\r\n"))

    def test_despues_de_la_primera_peticion_hablan_los_dos(self):
        """Un WebSocket: tras el saludo, cualquiera de los dos puede empezar."""
        contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        contexto.load_cert_chain(*certificado(carpeta_temporal(self)))
        escucha = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(escucha.close)

        def servidor():
            cruda, _ = escucha.accept()
            with contexto.wrap_socket(cruda, server_side=True) as c:
                c.recv(4096)
                c.sendall(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
                c.sendall(b"primero yo")
                c.sendall(b"eco " + c.recv(4096))
        threading.Thread(target=servidor, daemon=True).start()
        p, puerto = self.abrir(), escucha.getsockname()[1]
        p.cifrados = {("127.0.0.1", puerto)}
        _, conexion = por_socks(p.proxy, "127.0.0.1", puerto)
        with conexion:
            conexion.settimeout(5)
            conexion.sendall(b"GET /ws HTTP/1.1\r\nHost: ojo.test\r\nUpgrade: websocket\r\n\r\n")
            recibido = b""

            def hasta(final):
                nonlocal recibido
                while not recibido.endswith(final):
                    trozo = conexion.recv(4096)
                    self.assertTrue(trozo, recibido)  # se ha cortado antes de tiempo
                    recibido += trozo
            hasta(b"primero yo")
            conexion.sendall(b"hola")
            hasta(b"eco hola")


class DNS(ConPasarela):
    def preguntar(self, pasarela, nombre, tipo="A"):
        r = Resolutor([pasarela.dns], intentos=1, hosts={}).consultar(nombre, tipo)
        return r.rcode, r.valores(tipo)

    def test_da_solo_direcciones_permitidas_de_nombres_permitidos(self):
        p = self.abrir("*.ojo.test\n127.0.0.1", hosts={"dos.ojo.test": ["127.0.0.2", "127.0.0.1"], "seis.ojo.test": ["2606:2800:220:1::1"]})
        p.cliente.alcance.virtuales = {"cohorte.prueba": "127.0.0.1"}
        for nombre, tipo, esperado in (("dos.ojo.test", "A", (0, ["127.0.0.1"])), ("dos.ojo.test", "AAAA", (0, [])), ("seis.ojo.test", "AAAA", (0, ["2606:2800:220:1::1"])),
                                       ("cohorte.prueba", "A", (0, ["127.0.0.1"])), ("fuera.test", "A", (3, [])), ("dos.ojo.test", "TXT", (0, []))):
            with self.subTest(nombre=nombre, tipo=tipo):
                self.assertEqual(self.preguntar(p, nombre, tipo), esperado)

    def test_aguanta_paquetes_rotos(self):
        p = self.abrir()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for basura in (b"", b"\0", b"\0" * 12, b"\xff" * 40):
                s.sendto(basura, ("127.0.0.1", int(p.dns.rsplit(":", 1)[1])))
        self.assertEqual(self.preguntar(p, "ojo.test"), (0, ["127.0.0.1"]))


if __name__ == "__main__":
    unittest.main()
