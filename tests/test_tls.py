import ssl
import unittest
from pathlib import Path

from ojodedios.tls import ErrorCertificado, leer_certificado
from tests.laboratorio import carpeta_temporal, certificado


class Certificados(unittest.TestCase):
    def setUp(self):
        ruta, _ = certificado(carpeta_temporal(self), cn="api.ojo.test",
                              sans=("DNS:api.ojo.test", "DNS:*.interno.ojo.test", "IP:203.0.113.9"),
                              desde="20260102030405Z", hasta="20270607080910Z")
        self.der = ssl.PEM_cert_to_DER_cert(Path(ruta).read_text())

    def test_extrae_nombres_fechas_y_emisor(self):
        c = leer_certificado(self.der)
        self.assertEqual(c["cn"], "api.ojo.test")
        self.assertEqual(c["organizacion"], "Laboratorio")
        self.assertEqual(c["nombres"], ["api.ojo.test", "*.interno.ojo.test"])
        self.assertEqual(c["ips"], ["203.0.113.9"])
        self.assertEqual(c["desde"], "2026-01-02T03:04:05Z")
        self.assertEqual(c["hasta"], "2027-06-07T08:09:10Z")
        self.assertTrue(c["autofirmado"])

    def test_certificado_corrupto_da_error_controlado(self):
        for n in range(0, len(self.der), 7):
            with self.assertRaises(ErrorCertificado):
                leer_certificado(self.der[:n])


if __name__ == "__main__":
    unittest.main()
