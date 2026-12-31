import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

from ojodedios.dns import ErrorDNS, Resolutor, interpretar
from tests.laboratorio import ServidorDNS

# Respuestas reales de 1.1.1.1; los valores esperados salen de `dig`.
REALES = {
    "NS": ("123481800001000200000000076578616d706c6503636f6d0000020001c00c000200010001367100150468657261026e730a636c6f7564666c617265c014c00c0002000100013671000a07656c6c696f7474c02e",
           ["hera.ns.cloudflare.com", "elliott.ns.cloudflare.com"]),
    "MX": ("123481800001000100000000076578616d706c6503636f6d00000f0001c00c000f00010000012c0003000000", ["0 ."]),
    "TXT": ("123481800001000200000000076578616d706c6503636f6d0000100001c00c001000010000012c000c0b763d73706631202d616c6cc00c001000010000012c0021205f6b326e31793476773371746234736b6478396537647874393771726d6d7139",
            ["v=spf1 -all", "_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9"]),
    "SOA": ("123481800001000100000000076578616d706c6503636f6d0000060001c00c0006000100000708003207656c6c696f7474026e730a636c6f7564666c617265c01403646e73c034905f1895000027100000096000093a8000000708",
            ["elliott.ns.cloudflare.com dns.cloudflare.com 2422151317 10000 2400 604800 1800"]),
    "CAA": ("12348180000100010000000006676f6f676c6503636f6d0001010001c00c0101000100015180000f00056973737565706b692e676f6f67",
            ['0 issue "pki.goog"']),
    "AAAA": ("123481800001000200000000076578616d706c6503636f6d00001c0001c00c001c00010000004700102606470000100000000000006814179ac00c001c0001000000470010260647000010000000000000ac4293f3",
             ["2606:4700:10::6814:179a", "2606:4700:10::ac42:93f3"]),
}
CNAME_Y_A = "123481800001000200000000037777770667697468756203636f6d0000010001c00c0005000100000dce0002c010c010000100010000003600048c527103"


class Interpretar(unittest.TestCase):
    def test_respuestas_reales(self):
        for tipo, (hexadecimal, esperado) in REALES.items():
            with self.subTest(tipo):
                self.assertEqual(interpretar(bytes.fromhex(hexadecimal)).valores(tipo), esperado)

    def test_cadena_cname(self):
        r = interpretar(bytes.fromhex(CNAME_Y_A))
        self.assertEqual(r.valores("CNAME"), ["github.com"])
        self.assertEqual(r.valores("A"), ["140.82.113.3"])

    def test_paquetes_cortados_dan_un_error_controlado(self):
        completo = bytes.fromhex(CNAME_Y_A)
        for n in range(len(completo)):
            with self.assertRaises(ErrorDNS, msg=f"{n} bytes"):
                interpretar(completo[:n])

    def test_bucle_de_compresion_no_cuelga(self):
        cabecera = bytes.fromhex("123481800001000000000000")
        with self.assertRaises(ErrorDNS):
            interpretar(cabecera + b"\xc0\x0c" + b"\x00\x01\x00\x01")


ZONA = [
    ("ojo.test", "SOA", "ns1.ojo.test admin.ojo.test 1 2 3 4 5"),
    ("ojo.test", "NS", "ns1.ojo.test"),
    ("ojo.test", "A", "127.0.0.1"),
    ("ns1.ojo.test", "A", "127.0.0.1"),
    ("www.ojo.test", "CNAME", "ojo.test"),
    ("roto.ojo.test", "CNAME", "no-existe.azurewebsites.net"),
    ("solo6.ojo.test", "AAAA", "2001:db8::1"),
    ("*.comodin.ojo.test", "A", "127.0.0.9"),
]


class Consultas(unittest.TestCase):
    def setUp(self):
        self.dns = ServidorDNS(ZONA, axfr=True)
        self.addCleanup(self.dns.cerrar)
        self.r = Resolutor([self.dns.direccion], hosts={"fijo.htb": ["10.10.11.5"]})

    def test_ips_sigue_el_cname(self):
        self.assertEqual(self.r.ips("www.ojo.test"), ["127.0.0.1"])

    def test_ips_recurre_a_ipv6(self):
        self.assertEqual(self.r.ips("solo6.ojo.test"), ["2001:db8::1"])

    def test_etc_hosts_manda_sobre_el_dns(self):
        self.assertEqual(self.r.ips("fijo.htb"), ["10.10.11.5"])
        self.assertEqual(self.dns.consultas, [])

    def test_distingue_inexistente_de_sin_datos(self):
        self.assertTrue(self.r.consultar("nada.ojo.test").inexistente)
        self.assertFalse(self.r.consultar("ojo.test", "MX").inexistente)

    def test_cname_colgante(self):
        r = self.r.consultar("roto.ojo.test")
        self.assertTrue(r.inexistente)
        self.assertEqual(r.valores("CNAME"), ["no-existe.azurewebsites.net"])

    def test_no_repite_consultas_ya_hechas(self):
        self.r.ips("ojo.test")
        self.r.ips("ojo.test")
        self.assertEqual(self.dns.consultas.count(("ojo.test", "A")), 1)

    def test_no_busca_ipv6_de_un_nombre_que_no_existe(self):
        self.assertEqual(self.r.ips("nada.ojo.test"), [])
        self.assertNotIn(("nada.ojo.test", "AAAA"), self.dns.consultas)

    def test_comodin(self):
        self.assertEqual(self.r.comodin("comodin.ojo.test"), {"127.0.0.9"})
        self.assertEqual(self.r.comodin("ojo.test"), set())

    def test_transferencia_de_zona(self):
        nombres = {x.nombre for x in self.r.transferencia("ojo.test", "127.0.0.1", self.dns.puerto)}
        self.assertIn("roto.ojo.test", nombres)

    def test_transferencia_rechazada(self):
        with ServidorDNS(ZONA) as cerrado:
            self.assertEqual(self.r.transferencia("ojo.test", "127.0.0.1", cerrado.puerto), [])


class ALaVez(unittest.TestCase):
    """Veinte hilos que quieren saber lo mismo."""
    def todos(self, pregunta):
        salida = threading.Barrier(20)
        with ThreadPoolExecutor(20) as hilos:
            return list(hilos.map(lambda _: (salida.wait(), pregunta())[1], range(20)))

    def test_pregunta_uno_y_los_demas_esperan_su_respuesta(self):
        with ServidorDNS(ZONA) as dns:
            r = Resolutor([dns.direccion], hosts={})
            self.assertEqual(self.todos(lambda: r.ips("ojo.test")), [["127.0.0.1"]] * 20)
            self.assertEqual(len(dns.consultas), 1)
            self.assertEqual(self.todos(lambda: r.comodin("comodin.ojo.test")), [{"127.0.0.9"}] * 20)
            self.assertEqual(len(dns.consultas), 1 + 3)

    def test_tambien_comparten_el_fallo_y_luego_se_vuelve_a_preguntar(self):
        def falla():
            with self.assertRaises(ErrorDNS):
                r.consultar("ojo.test")
        with ServidorDNS([], mudo=True) as mudo:
            r = Resolutor([mudo.direccion], tiempo=0.2, intentos=2)
            antes = time.monotonic()
            self.todos(falla)
            self.assertLess(time.monotonic() - antes, 2)  # si esperaran su turno para fallar, serían 8
            self.assertEqual(len(mudo.consultas), 2)
            falla()
            self.assertEqual(len(mudo.consultas), 4)


class Averias(unittest.TestCase):
    def test_pasa_al_siguiente_servidor_si_uno_no_contesta(self):
        with ServidorDNS([], mudo=True) as mudo, ServidorDNS(ZONA) as bueno:
            r = Resolutor([mudo.direccion, bueno.direccion], tiempo=0.2)
            self.assertEqual(r.ips("ojo.test"), ["127.0.0.1"])

    def test_sin_respuesta_es_error_y_no_inexistente(self):
        with ServidorDNS([], mudo=True) as mudo:
            with self.assertRaises(ErrorDNS):
                Resolutor([mudo.direccion], tiempo=0.05, intentos=2).consultar("ojo.test")

    def test_respuesta_truncada_reintenta_por_tcp(self):
        with ServidorDNS(ZONA, truncar=True) as dns:
            self.assertEqual(Resolutor([dns.direccion]).ips("ojo.test"), ["127.0.0.1"])

    def test_ignora_respuestas_con_identificador_ajeno(self):
        with ServidorDNS(ZONA, id_falso=True) as dns:
            with self.assertRaises(ErrorDNS):
                Resolutor([dns.direccion], tiempo=0.1, intentos=1).consultar("ojo.test")


if __name__ == "__main__":
    unittest.main()
