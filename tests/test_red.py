import gzip
import socket
import ssl
import threading
import time
import unittest

from ojodedios.alcance import Alcance
from ojodedios.dns import Resolutor
from ojodedios.red import Cliente, ErrorRed, FueraDeAlcance, HostCaido, Respuesta
from tests.laboratorio import ProxyConnect, ServidorHTTP, carpeta_temporal, certificado

HOSTS = {"ojo.test": ["127.0.0.1"], "www.ojo.test": ["127.0.0.1"], "fuera.test": ["127.0.0.1"]}


def cliente(alcance, **opciones):
    opciones = {"ritmo_host": 1000, "ritmo_total": 1000, "tiempo": 2, **opciones}
    alcance = Alcance.de_texto(alcance)
    return Cliente(alcance, Resolutor(["127.0.0.1:1"], tiempo=0.05, intentos=1, hosts=HOSTS, situar=alcance.ip_de), **opciones)


class ConServidor(unittest.TestCase):
    def servir(self, responder, **opciones):
        servidor = ServidorHTTP(responder, **opciones)
        self.addCleanup(servidor.cerrar)
        return servidor

    def cliente(self, alcance="ojo.test\n127.0.0.1", **opciones):
        c = cliente(alcance, **opciones)
        self.addCleanup(c.cerrar)
        return c


class Peticiones(ConServidor):
    def test_devuelve_estado_cabeceras_y_cuerpo(self):
        s = self.servir(lambda p: (418, [("X-Uno", "a"), ("Set-Cookie", "x=1"), ("Set-Cookie", "y=2")], "té".encode()))
        r = self.cliente().pedir(f"http://ojo.test:{s.puerto}/tetera?a=1")
        self.assertEqual((r.estado, r.texto, r.ip), (418, "té", "127.0.0.1"))
        self.assertEqual(r.cabecera("x-uno"), "a")
        self.assertEqual(r.todas("set-cookie"), ["x=1", "y=2"])
        self.assertEqual(s.peticiones[0].objetivo, "/tetera?a=1")
        self.assertEqual(s.peticiones[0].cabeceras["Host"], f"ojo.test:{s.puerto}")

    def test_un_fichero_grande_no_se_copia_entero_con_cada_trozo(self):
        s = self.servir(lambda p: (200, [], b"x" * 40_000_000))
        antes = time.thread_time()  # solo lo que trabaja quien lee, no quien sirve
        r = self.cliente().pedir(f"http://ojo.test:{s.puerto}/", limite=40_000_000)
        self.assertLess(time.thread_time() - antes, 1)
        self.assertEqual((len(r.cuerpo), r.truncado), (40_000_000, False))

    def test_envia_las_cabeceras_del_programa(self):
        s = self.servir(lambda p: (200, [], b""))
        self.cliente(cabeceras={"X-Bug-Bounty": "cazador", "User-Agent": "propio"}).pedir(f"http://ojo.test:{s.puerto}/")
        self.assertEqual(s.peticiones[0].cabeceras["X-Bug-Bounty"], "cazador")
        self.assertEqual(s.peticiones[0].cabeceras.get_all("User-Agent"), ["propio"])

    def test_dominio_internacional_viaja_en_punycode(self):
        s = self.servir(lambda p: (200, [], b""))
        c = self.cliente("ñandú.test\n127.0.0.1")
        c.resolutor.hosts = {"xn--and-6ma2c.test": ["127.0.0.1"]}
        c.pedir(f"http://ñandú.test:{s.puerto}/")
        self.assertEqual(s.peticiones[0].cabeceras["Host"], f"xn--and-6ma2c.test:{s.puerto}")

    def test_un_juego_de_letras_con_trampa_no_esconde_la_pagina_ni_cuelga(self):
        """Python tiene juegos que no son de la web: con unos falla al leer y con «punycode» tarda minutos."""
        cuerpo = "contraseña ".encode() + b"b9" * 60_000
        for juego in ("undefined", "idna", "punycode", "no-existe", "zlib"):
            with self.subTest(juego):
                antes = time.process_time()
                r = Respuesta("GET", "http://a/", 200, [("Content-Type", f"text/html; charset={juego}")], cuerpo)
                self.assertTrue(r.texto.startswith("contraseña "))
                self.assertLess(time.process_time() - antes, 1)
        self.assertEqual(Respuesta("GET", "http://a/", 200, [("Content-Type", "text/html; charset=ISO-8859-1")], "ñ".encode("latin-1")).texto, "ñ")

    def test_descomprime_gzip(self):
        s = self.servir(lambda p: (200, [("Content-Encoding", "gzip")], gzip.compress(b"hola" * 100)))
        self.assertEqual(self.cliente().pedir(f"http://ojo.test:{s.puerto}/").texto, "hola" * 100)

    def test_bomba_gzip_se_corta_en_el_limite(self):
        s = self.servir(lambda p: (200, [("Content-Encoding", "gzip")], gzip.compress(b"\0" * 5_000_000)))
        r = self.cliente().pedir(f"http://ojo.test:{s.puerto}/", limite=10_000)
        self.assertEqual(len(r.cuerpo), 10_000)
        self.assertTrue(r.truncado)

    def test_cuerpo_grande_se_corta_en_el_limite(self):
        s = self.servir(lambda p: (200, [], b"x" * 50_000))
        c = self.cliente()
        r = c.pedir(f"http://ojo.test:{s.puerto}/", limite=1000)
        self.assertEqual((len(r.cuerpo), r.truncado), (1000, True))
        self.assertEqual(len(c.pedir(f"http://ojo.test:{s.puerto}/", limite=60_000).cuerpo), 50_000)

    def test_reutiliza_la_conexion(self):
        s = self.servir(lambda p: (200, [], b"ok"))
        c = self.cliente()
        for _ in range(3):
            c.pedir(f"http://ojo.test:{s.puerto}/")
        self.assertEqual(len({p.origen for p in s.peticiones}), 1)

    def test_reintenta_si_la_conexion_reutilizada_habia_caducado(self):
        s = self.servir(lambda p: (200, [], b"ok"))
        c = self.cliente()
        c.pedir(f"http://ojo.test:{s.puerto}/")
        for conexiones in c._libres.values():
            conexiones[0].sock.shutdown(socket.SHUT_RDWR)
        self.assertEqual(c.pedir(f"http://ojo.test:{s.puerto}/").estado, 200)

    def test_codifica_espacios_y_no_ascii_sin_tocar_lo_demas(self):
        s = self.servir(lambda p: (200, [], b""))
        self.cliente().pedir(f"http://ojo.test:{s.puerto}/a%0d%0ab/../ñ?q='\"<>{{}}")
        self.assertEqual(s.peticiones[0].objetivo, "/a%0d%0ab/../%C3%B1?q='\"<>{}")


class HacerCumplirElAlcance(ConServidor):
    def test_host_fuera_no_recibe_nada(self):
        s = self.servir(lambda p: (200, [], b""))
        with self.assertRaises(FueraDeAlcance):
            self.cliente().pedir(f"http://fuera.test:{s.puerto}/")
        self.assertEqual(s.peticiones, [])

    def test_ruta_excluida_no_recibe_nada(self):
        s = self.servir(lambda p: (200, [], b""))
        with self.assertRaises(FueraDeAlcance):
            self.cliente("ojo.test\n127.0.0.1\n!ojo.test/logout").pedir(f"http://ojo.test:{s.puerto}/logout")
        self.assertEqual(s.peticiones, [])

    def test_el_puerto_vetado_de_una_ip_no_se_toca_aunque_se_llegue_por_un_nombre(self):
        s = self.servir(lambda p: (200, [], b""))
        c = self.cliente(f"ojo.test\n127.0.0.1\n!127.0.0.1:{s.puerto}")
        for tocar in (lambda: c.pedir(f"http://ojo.test:{s.puerto}/"), lambda: c.tcp("ojo.test", s.puerto), lambda: c.examinar_tls("ojo.test", s.puerto)):
            with self.assertRaises(FueraDeAlcance):
                tocar()
        self.assertEqual(s.peticiones, [])

    def test_nombre_que_apunta_a_nuestra_maquina_no_se_toca(self):
        s = self.servir(lambda p: (200, [], b""))
        with self.assertRaisesRegex(FueraDeAlcance, "127.0.0.1"):
            self.cliente("ojo.test").pedir(f"http://ojo.test:{s.puerto}/")
        self.assertEqual(s.peticiones, [])

    def test_sigue_redirecciones_dentro_del_alcance(self):
        s = self.servir(lambda p: (302, [("Location", "/fin")], b"") if p.ruta == "/" else (200, [], b"fin"))
        r = self.cliente().pedir(f"http://ojo.test:{s.puerto}/", seguir=True)
        self.assertEqual((r.texto, r.url), ("fin", f"http://ojo.test:{s.puerto}/fin"))
        self.assertEqual(r.historia, [f"http://ojo.test:{s.puerto}/"])

    def test_no_sigue_redirecciones_que_salen_del_alcance(self):
        ajeno = self.servir(lambda p: (200, [], b"ajeno"))
        s = self.servir(lambda p: (302, [("Location", f"http://fuera.test:{ajeno.puerto}/x")], b""))
        r = self.cliente().pedir(f"http://ojo.test:{s.puerto}/", seguir=True)
        self.assertEqual((r.estado, r.fuera), (302, f"http://fuera.test:{ajeno.puerto}/x"))
        self.assertEqual(ajeno.peticiones, [])

    def test_si_el_destino_no_contesta_se_queda_con_la_redireccion(self):
        for destino in ("http://no-existe.ojo.test/", "http://ojo.test:1/"):
            with self.subTest(destino):
                s = self.servir(lambda p: (302, [("Location", destino)], b""))
                r = self.cliente(f"ojo.test\n*.ojo.test\n127.0.0.1").pedir(f"http://ojo.test:{s.puerto}/", seguir=True)
                self.assertEqual((r.estado, r.fuera), (302, destino))

    def test_no_sigue_redirecciones_a_rutas_excluidas(self):
        s = self.servir(lambda p: (302, [("Location", "/logout")], b""))
        self.cliente("ojo.test\n127.0.0.1\n!ojo.test/logout").pedir(f"http://ojo.test:{s.puerto}/", seguir=True)
        self.assertEqual([p.ruta for p in s.peticiones], ["/"])

    def test_bucle_de_redirecciones_termina(self):
        s = self.servir(lambda p: (302, [("Location", "/")], b""))
        self.assertEqual(self.cliente().pedir(f"http://ojo.test:{s.puerto}/", seguir=True).estado, 302)
        self.assertLessEqual(len(s.peticiones), 6)


    def test_tcp_directo_tambien_respeta_el_alcance(self):
        s = self.servir(lambda p: (200, [], b""))
        self.cliente().tcp("ojo.test", s.puerto).close()
        for alcance, host in (("ojo.test\n127.0.0.1", "fuera.test"), ("ojo.test", "ojo.test"), ("ojo.test:1\n127.0.0.1", "ojo.test")):
            with self.assertRaises(FueraDeAlcance):
                self.cliente(alcance).tcp(host, s.puerto)

    def test_tcp_no_acepta_una_ip_que_no_sea_del_nombre(self):
        with self.assertRaises(FueraDeAlcance):
            self.cliente().tcp("ojo.test", 80, ip="93.184.216.34")


class Averias(ConServidor):
    def test_puerto_cerrado(self):
        with self.assertRaises(ErrorRed) as e:
            self.cliente().pedir("http://ojo.test:1/")
        self.assertEqual(e.exception.motivo, "rechazada")

    def test_servidor_que_gotea_no_bloquea(self):
        def gotear(conexion):
            with conexion:
                conexion.recv(1000)
                conexion.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                try:
                    while True:
                        conexion.sendall(b".")
                        time.sleep(0.05)
                except OSError:
                    pass
        escucha = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(escucha.close)
        threading.Thread(target=lambda: gotear(escucha.accept()[0]), daemon=True).start()
        inicio = time.monotonic()
        r = self.cliente(tiempo=0.3, plazo=0.5).pedir(f"http://ojo.test:{escucha.getsockname()[1]}/")
        self.assertLess(time.monotonic() - inicio, 2)
        self.assertTrue(r.truncado)

    def test_si_el_servidor_se_atasca_conserva_lo_recibido(self):
        escucha = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(escucha.close)
        abiertas = []

        def atascarse():
            conexion, _ = escucha.accept()
            abiertas.append(conexion)
            conexion.recv(1000)
            conexion.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nprimera parte")
        threading.Thread(target=atascarse, daemon=True).start()
        r = self.cliente(tiempo=0.3).pedir(f"http://ojo.test:{escucha.getsockname()[1]}/")
        abiertas[0].close()
        self.assertEqual((r.texto, r.truncado), ("primera parte", True))

    def test_basura_en_lugar_de_http(self):
        escucha = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(escucha.close)

        def contestar():
            while True:
                try:
                    conexion, _ = escucha.accept()
                except OSError:
                    return
                with conexion:
                    conexion.recv(1000)
                    conexion.sendall(b"SSH-2.0-OpenSSH\r\n")
        threading.Thread(target=contestar, daemon=True).start()
        with self.assertRaises(ErrorRed) as e:
            self.cliente().pedir(f"http://ojo.test:{escucha.getsockname()[1]}/")
        self.assertEqual(e.exception.motivo, "protocolo")

    def test_deja_de_insistir_en_un_host_caido(self):
        c = self.cliente()
        for _ in range(6):
            with self.assertRaises(ErrorRed):
                c.pedir("http://ojo.test:1/")
        with self.assertRaises(HostCaido):
            c.pedir("http://ojo.test:1/")

    def test_429_espera_lo_que_pide_el_servidor_y_reintenta(self):
        respuestas = [(429, [("Retry-After", "1")], b""), (200, [], b"ya")]
        s = self.servir(lambda p: respuestas[min(len(s.peticiones), 2) - 1])
        c = self.cliente()
        inicio = time.monotonic()
        self.assertEqual(c.pedir(f"http://ojo.test:{s.puerto}/").texto, "ya")
        self.assertGreaterEqual(time.monotonic() - inicio, 1.0)
        self.assertEqual(c.frenadas, {"ojo.test": 1})


class ConTLS(ConServidor):
    def servidor_tls(self, **datos):
        return self.servir(lambda p: (200, [], b"seguro"), tls=certificado(carpeta_temporal(self), **datos))

    def test_acepta_certificados_no_validos_y_los_describe(self):
        s = self.servidor_tls(sans=("DNS:ojo.test", "DNS:oculto.ojo.test"))
        r = self.cliente().pedir(f"https://ojo.test:{s.puerto}/")
        self.assertEqual(r.texto, "seguro")
        self.assertEqual(r.certificado["nombres"], ["ojo.test", "oculto.ojo.test"])

    def test_explica_que_le_pasa_al_certificado(self):
        s = self.servidor_tls()
        self.assertEqual(self.cliente().examinar_tls("ojo.test", s.puerto)["problema"], "autofirmado")

    def test_detecta_versiones_obsoletas(self):
        s = self.servidor_tls()
        self.assertEqual(self.cliente().examinar_tls("ojo.test", s.puerto)["obsoleta"], "")
        contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        contexto.load_cert_chain(*certificado(carpeta_temporal(self)))
        contexto.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        contexto.set_ciphers("ALL:@SECLEVEL=0")
        viejo = self.servir(lambda p: (200, [], b""))
        viejo.servidor.socket = contexto.wrap_socket(viejo.servidor.socket, server_side=True, do_handshake_on_connect=False)
        self.assertEqual(self.cliente().examinar_tls("ojo.test", viejo.puerto)["obsoleta"], "TLSv1.1")

    def test_examinar_tls_respeta_el_alcance(self):
        with self.assertRaises(FueraDeAlcance):
            self.cliente().examinar_tls("fuera.test", 443)


class PorProxy(ConServidor):
    def test_http_pasa_por_el_proxy_con_url_absoluta(self):
        proxy = self.servir(lambda p: (200, [], b"via proxy"))
        r = self.cliente(proxy=f"http://127.0.0.1:{proxy.puerto}").pedir("http://ojo.test/a?b=1")
        self.assertEqual(r.texto, "via proxy")
        self.assertEqual(proxy.peticiones[0].objetivo, "http://ojo.test/a?b=1")

    def test_https_abre_un_tunel(self):
        destino = self.servir(lambda p: (200, [], b"dentro"), tls=certificado(carpeta_temporal(self)))
        proxy = self.tunel()
        r = self.cliente(proxy=f"http://127.0.0.1:{proxy.puerto}").pedir(f"https://ojo.test:{destino.puerto}/")
        self.assertEqual((r.texto, proxy.pedidos), ("dentro", [f"ojo.test:{destino.puerto}"]))

    def test_un_nombre_que_el_proxy_no_sabria_resolver_va_por_un_tunel_a_su_ip(self):
        for tls in (None, certificado(carpeta_temporal(self))):
            destino, proxy = self.servir(lambda p: (200, [], p.cabeceras["Host"].encode()), tls=tls), self.tunel()
            c = self.cliente("127.0.0.1", proxy=f"http://127.0.0.1:{proxy.puerto}")
            c.alcance.virtuales = {"cohorte.prueba": "127.0.0.1"}
            r = c.pedir(f"{'https' if tls else 'http'}://cohorte.prueba:{destino.puerto}/")
            self.assertEqual((r.texto, proxy.pedidos), (f"cohorte.prueba:{destino.puerto}", [f"127.0.0.1:{destino.puerto}"]))

    def tunel(self):
        proxy = ProxyConnect()
        self.addCleanup(proxy.cerrar)
        return proxy


if __name__ == "__main__":
    unittest.main()
