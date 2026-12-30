"""Reconocer datos de personas en lo que contesta una dirección, sin confundirlos con lo que es normal publicar."""

import json
import unittest

from ojodedios.analisis.personales import mirar


def cuenta_de(cosa):
    return mirar(cosa if isinstance(cosa, str) else json.dumps(cosa))


class Personales(unittest.TestCase):
    def test_una_lista_de_personas(self):
        m = cuenta_de([{"id": 1, "nombre": "Ana", "correo": "ana@olimpo.example", "telefono": "+34 600 111 222"}, {"id": 2, "nombre": "Bruno", "correo": "bruno@olimpo.example", "telefono": "600111333"}])
        self.assertEqual(m.cuantos, {"correos": 2, "teléfonos": 2})
        self.assertTrue(m.de_varios)
        self.assertFalse(m.con_claves)

    def test_contrasenas_y_sus_resumenes(self):
        for valor in ({"password_hash": "5f4dcc3b5aa765d61d8327deb882cf99"}, {"clave": "Verano2024"}, {"x": "$2b$12$KIXQ7S6y8mWvT1mS0Yt5UeJ9i1vQe9yQ3gk1m3l1w1J8m2o3p4q5r"}, {"user": {"pwd": "abc123"}}):
            self.assertTrue(cuenta_de(valor).con_claves, valor)
        for valor in ({"password": "********"}, {"password": None}, {"password": ""}, {"password": True}, {"hash": "abc"}, {"password": "string"}, {"clave": "color", "valor": "rojo"}, {"passwordResetUrl": "/reset"}, {"etag_hash": "5f4dcc3b5aa765d61d8327deb882cf99"}):
            self.assertFalse(cuenta_de(valor).con_claves, valor)

    def test_documentos_cuentas_del_banco_y_tarjetas_solo_si_cuadran(self):
        self.assertEqual(cuenta_de({"dni": "12345678Z", "iban": "ES9121000418450200051332", "n": "4111 1111 1111 1111"}).cuantos, {"documentos": 1, "cuentas de banco": 1, "tarjetas": 1})
        self.assertEqual(cuenta_de({"ref": "12345678A", "iban": "ES0021000418450200051332", "n": "4111 1111 1111 1112", "ean": "8410076472885", "ms": 1767052800000}).cuantos, {})

    def test_lo_que_es_normal_publicar(self):
        for cosa in ({"contacto": "info@olimpo.example"}, {"email": "soporte@olimpo.example", "tel": "900 100 200"}, {"name": "paquete", "author": "ana@x.example", "maintainers": [{"email": "a@x.example"}, {"email": "b@x.example"}]},
                     [{"titulo": "Lanza", "precio": 20}], "hola", "", "[1, 2", {"error": "correo no válido"}, {"productos": [{"nombre": "x", "clave": "lanza-1"}]}):
            m = cuenta_de(cosa)
            self.assertFalse(m.de_varios or m.con_claves, (cosa, m))

    def test_en_una_pagina_cuenta_los_correos_y_poco_mas(self):
        m = mirar("<p>Ana Ruiz</p><a href=mailto:ana@olimpo.example>ana@olimpo.example</a><p>IBAN ES91 2100 0418 4502 0005 1332</p>")
        self.assertEqual(m.cuantos, {"correos": 1, "cuentas de banco": 1})

    def test_lo_dice_en_una_frase_sin_ensenar_ninguno(self):
        texto = str(cuenta_de([{"correo": "ana@olimpo.example", "password_hash": "5f4dcc3b5aa765d61d8327deb882cf99"}, {"correo": "bruno@olimpo.example", "password_hash": "7c4a8d09ca3762af61e59520943dc264"}]))
        self.assertEqual(texto, "2 correos y 2 contraseñas o sus resúmenes")

    def test_un_texto_enorme_o_retorcido_no_lo_cuelga(self):
        import time
        inicio = time.monotonic()
        for texto in ("a@" * 200_000, "1" * 500_000, "[" * 100_000, "x@y." * 100_000, "ES" + "1 " * 200_000):
            mirar(texto)
        self.assertLess(time.monotonic() - inicio, 3)


if __name__ == "__main__":
    unittest.main()
