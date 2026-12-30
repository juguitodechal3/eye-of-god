"""De lo que se escribe en la ventana a un alcance y unas opciones."""

import unittest
from unittest import mock

from ojodedios.programa import pedido
from ojodedios.programa.pedido import ErrorPedido, explicar, leer
from tests.laboratorio import carpeta_temporal

BASE = {"objetivo": "acme.com", "permiso": "mio", "modo": "normal"}
RUTAS = """Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
enp3s0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
enp3s0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
"""
VPN = "tun0\t0000810A\t01000A0A\t0003\t0\t0\t0\t0000FFFF\t0\t0\t0\n"


class Traduccion(unittest.TestCase):
    def reglas(self, **cambios):
        a = leer(BASE | cambios).alcance
        return [r.texto for r in a.incluye], [r.texto for r in a.excluye]

    def test_un_dominio_es_solo_ese_dominio_salvo_que_se_pidan_sus_subdominios(self):
        self.assertEqual(self.reglas(), (["acme.com"], []))
        self.assertEqual(self.reglas(subdominios=True), (["acme.com", "*.acme.com"], []))

    def test_admite_varios_separados_como_salga(self):
        self.assertEqual(self.reglas(objetivo=" acme.com, 10.0.0.5;\n https://api.acme.com/v2  acme.com ")[0], ["acme.com", "10.0.0.5", "https://api.acme.com/v2"])

    def test_los_subdominios_solo_se_piden_a_los_dominios_enteros(self):
        self.assertEqual(self.reglas(objetivo="acme.com 10.0.0.0/30 https://a.test/x b.test:8080 *.c.test", subdominios=True)[0],
                         ["acme.com", "*.acme.com", "10.0.0.0/30", "https://a.test/x", "b.test:8080", "*.c.test"])

    def test_lo_que_no_se_toca_se_excluye(self):
        self.assertEqual(self.reglas(evitar="pagos.acme.com, !acme.com/salir", subdominios=True)[1], ["pagos.acme.com", "acme.com/salir"])

    def test_el_permiso_queda_escrito_en_el_alcance(self):
        for permiso, detalle, esperado in (("laboratorio", "", "laboratorio de práctica"), ("mio", "", "es mío"), ("recompensas", "https://acme.com/bounty#reglas", "https://acme.com/bounty#reglas"),
                                           ("encargo", "Acme S.A.", "encargo de Acme S.A.")):
            with self.subTest(permiso):
                self.assertEqual(leer(BASE | {"permiso": permiso, "detalle": detalle}).alcance.autorizacion, esperado)

    def test_el_ritmo_depende_de_a_quien_se_mira_y_se_puede_cambiar(self):
        self.assertEqual(leer(BASE).opciones.ritmo, 10)
        o = leer(BASE | {"permiso": "laboratorio"}).opciones
        self.assertEqual((o.ritmo, o.hilos, o.oast, o.puertos), (150, 80, False, "todos"))  # sus máquinas no tienen salida a internet: no podrían llamar a nadie
        self.assertEqual(leer(BASE | {"permiso": "laboratorio", "ritmo": "2,5"}).opciones.ritmo, 2.5)

    def test_se_llama_como_el_primer_objetivo_si_no_se_le_da_nombre(self):
        self.assertEqual(leer(BASE | {"objetivo": "https://api.acme.com:8443/v2 b.test"}).programa, "api.acme.com")
        self.assertEqual(leer(BASE | {"objetivo": "10.0.0.0/30"}).programa, "10.0.0.0/30")
        self.assertEqual(leer(BASE | {"nombre": "  Acme  #1 "}).programa, "Acme 1")

    def test_la_cabecera_va_en_todas_las_peticiones(self):
        self.assertEqual(leer(BASE | {"cabecera": "X-Bug-Bounty: yo"}).alcance.cabeceras, {"X-Bug-Bounty": "yo"})

    def test_ningun_campo_puede_colar_otra_linea_en_el_alcance(self):
        p = leer(BASE | {"nombre": "a\n*.ajeno.com", "permiso": "encargo", "detalle": "b\n@ritmo: 9999\najeno.com", "cabecera": "X-A: b\najeno.com"})
        self.assertEqual([r.texto for r in p.alcance.incluye], ["acme.com"])
        self.assertIsNone(p.alcance.ritmo)
        self.assertEqual(len(p.alcance.texto.splitlines()), 4)


class Rechazos(unittest.TestCase):
    def test_dice_que_falta_y_en_que_campo(self):
        for cambios, campo, motivo in (
                ({"objetivo": "  "}, "objetivo", "dominio"), ({"objetivo": "acme"}, "objetivo", None), ({"objetivo": "10.0.0.0/8"}, "objetivo", "demasiado grande"),
                ({"objetivo": "10.0.0.300"}, "objetivo", "no es una IP"), ({"objetivo": "ftp://acme.com"}, "objetivo", "http"),
                ({"objetivo": "@ritmo:5"}, "objetivo", "@ritmo"), ({"objetivo": "!acme.com"}, "objetivo", None), ({"evitar": "10.0.0.300"}, "evitar", "no es una IP"),
                ({"permiso": ""}, "permiso", "permiso"), ({"permiso": "porque-si"}, "permiso", "permiso"), ({"permiso": "recompensas", "detalle": " "}, "detalle", "programa"),
                ({"permiso": "encargo"}, "detalle", "encarg"), ({"ritmo": "nan"}, "ritmo", "mayor que cero"), ({"ritmo": "0"}, "ritmo", "mayor que cero"), ({"cabecera": "hola"}, "cabecera", "Nombre: valor"),
                ({"modo": "raro"}, "modo", None), ({"objetivo": "10.0.0.1", "modo": "pasivo"}, "modo", "dominio"),
                ({"objetivo": "panel.htb 10.0.0.1", "modo": "pasivo"}, "modo", "dominio")):
            with self.subTest(cambios):
                if cambios == {"objetivo": "acme"}:  # una máquina de la red local: vale
                    self.assertEqual(leer(BASE | cambios).programa, "acme")
                    continue
                with self.assertRaises(ErrorPedido) as e:
                    leer(BASE | cambios)
                self.assertEqual(e.exception.campo, campo)
                self.assertNotIn("línea", str(e.exception))
                self.assertIn(motivo or "", str(e.exception))

    def test_no_se_fia_de_los_tipos(self):
        for raro in (None, 7, ["acme.com"], {"a": 1}):
            for campo in ("objetivo", "permiso", "modo", "ritmo", "nombre", "evitar"):
                with self.subTest(f"{campo}={raro}"):
                    try:
                        leer(BASE | {campo: raro})
                    except ErrorPedido:
                        pass

    def test_el_modo_pasivo_no_necesita_permiso_y_los_demas_si(self):
        self.assertEqual(leer(BASE | {"permiso": "", "modo": "pasivo"}).alcance.autorizacion, "")


class QueMas(unittest.TestCase):
    """Lo que se marca para que llegue más lejos. De serie, nada."""

    CUENTA = {"sitio": "https://acme.com/entrar", "usuario": "ana", "clave": "de-prueba", "pegado": ""}

    def opciones(self, **cambios):
        return leer(BASE | cambios).opciones

    def test_de_serie_no_rellena_formularios_ni_cambia_nada(self):
        o = self.opciones()
        self.assertEqual((o.puertos, o.formularios, o.tocar, o.cuentas), ("", False, False, 0))

    def test_cada_casilla_enciende_lo_suyo(self):
        self.assertEqual(self.opciones(puertos=True).puertos, "todos")
        self.assertTrue(self.opciones(formularios=True).formularios)
        self.assertTrue(self.opciones(tocar=True).tocar)

    def test_solo_vale_marcada_de_verdad(self):
        for raro in ("si", "on", 1, [True], None):
            with self.subTest(raro):
                o = self.opciones(puertos=raro, formularios=raro, tocar=raro)
                self.assertEqual((o.puertos, o.formularios, o.tocar), ("", False, False))

    def test_cambiar_cosas_solo_se_puede_en_un_laboratorio_o_en_lo_tuyo(self):
        for permiso, detalle in (("recompensas", "https://hackerone.com/acme"), ("encargo", "Acme")):
            with self.subTest(permiso), self.assertRaises(ErrorPedido) as e:
                leer(BASE | {"permiso": permiso, "detalle": detalle, "tocar": True})
            self.assertEqual(e.exception.campo, "tocar")
        self.assertTrue(self.opciones(permiso="laboratorio", tocar=True).tocar)

    def test_en_pasivo_no_toca_nada_aunque_este_marcado(self):
        p = leer(BASE | {"modo": "pasivo", "puertos": True, "formularios": True, "tocar": True, "cuentas": [self.CUENTA]})
        self.assertEqual((p.opciones.puertos, p.opciones.formularios, p.opciones.tocar, p.opciones.cuentas, p.cuentas), ("", False, False, 0, []))

    def test_las_cuentas_van_aparte_y_nunca_a_las_opciones(self):
        p = leer(BASE | {"cuentas": [self.CUENTA, {"sitio": "https://acme.com", "pegado": "sesion=de-prueba"}]})
        self.assertEqual([(c.sitio, c.usuario, c.clave, c.pegado) for c in p.cuentas], [("https://acme.com/entrar", "ana", "de-prueba", ""), ("https://acme.com", "", "", "sesion=de-prueba")])
        self.assertEqual(p.opciones.cuentas, 2)
        self.assertNotIn("de-prueba", f"{p}{p.alcance.texto}")

    def test_una_clave_se_respeta_letra_a_letra(self):
        p = leer(BASE | {"cuentas": [self.CUENTA | {"clave": "  con  espacios # y ñ "}]})
        self.assertEqual(p.cuentas[0].clave, "  con  espacios # y ñ ")

    def test_una_cuenta_a_medias_dice_que_le_falta(self):
        for cuenta, motivo in (({"sitio": ""}, "por dónde se entra"), ({"sitio": "acme.com"}, "https://"), ({"sitio": "https://ajena.com/entrar"}, "no está entre lo que vas a mirar"),
                               ({"usuario": ""}, "usuario"), ({"clave": ""}, "clave"), ({"pegado": "a=1"}, "no las dos cosas"), ({"usuario": 7}, "texto")):
            with self.subTest(cuenta), self.assertRaises(ErrorPedido) as e:
                leer(BASE | {"cuentas": [self.CUENTA | cuenta]})
            self.assertEqual(e.exception.campo, "cuentas")
            self.assertIn(motivo, str(e.exception))
            self.assertNotIn("de-prueba", str(e.exception))
        for raro in ("x", {"a": 1}, [7], [None], [self.CUENTA] * 9):
            with self.subTest(raro), self.assertRaises(ErrorPedido) as e:
                leer(BASE | {"cuentas": raro})
            self.assertEqual(e.exception.campo, "cuentas")

    def test_caben_programas_con_cientos_de_objetivos(self):
        muchos = " ".join(f"sitio-numero-{n}.acme.com" for n in range(1200))
        self.assertEqual(len(leer(BASE | {"objetivo": muchos, "evitar": muchos.replace("sitio", "pagos")}).alcance.incluye), 1200)


class Explicacion(unittest.TestCase):
    def ver(self, objetivo, rutas=RUTAS + VPN, **cambios):
        tabla = carpeta_temporal(self) / "route"
        tabla.write_text(rutas)
        with mock.patch.object(pedido, "RUTAS", tabla):
            return explicar({"objetivo": objetivo, **cambios})

    def test_dice_que_se_va_a_mirar_con_palabras(self):
        for objetivo, cambios, miras in (
                ("acme.com", {}, ["acme.com"]), ("acme.com", {"subdominios": True}, ["acme.com y todos sus subdominios"]), ("*.acme.com", {}, ["los subdominios de acme.com"]),
                ("10.129.0.0/24", {}, ["las 256 direcciones de 10.129.0.0/24"]), ("https://acme.com/", {}, ["acme.com, solo en el puerto 443"]),
                ("acme.com/tienda", {}, ["acme.com, solo en /tienda"]), ("http://10.129.0.7:8080/a", {}, ["10.129.0.7, solo en el puerto 8080 y en /a"]),
                ("acme.com b.test", {"subdominios": True}, ["acme.com y todos sus subdominios", "b.test y todos sus subdominios"])):
            with self.subTest(objetivo):
                self.assertEqual(self.ver(objetivo, **cambios)["miras"], miras)

    def test_ofrece_los_subdominios_solo_si_hay_un_dominio_entero(self):
        self.assertEqual(self.ver("acme.com 10.129.0.1 b.test")["dominios"], ["acme.com", "b.test"])
        self.assertEqual(self.ver("10.129.0.1 https://acme.com")["dominios"], [])

    def test_lo_que_no_se_toca_tambien_se_dice(self):
        self.assertEqual(self.ver("acme.com", evitar="acme.com/salir")["evitas"], ["acme.com/salir"])

    def test_todavia_sin_escribir_nada_no_es_un_error(self):
        self.assertEqual(self.ver("  "), {"miras": [], "evitas": [], "dominios": [], "avisos": []})

    def test_no_pide_el_permiso_hasta_que_se_escanea(self):
        self.assertEqual(self.ver("acme.com", permiso="")["miras"], ["acme.com"])

    def test_avisa_si_no_hay_camino_hacia_una_red_privada(self):
        self.assertEqual(self.ver("10.129.13.43")["avisos"], [])
        aviso, = self.ver("10.129.13.43", RUTAS)["avisos"]
        self.assertIn("VPN", aviso)
        self.assertEqual(self.ver("192.168.0.7 8.8.8.8 127.0.0.1 acme.com", RUTAS)["avisos"], [])
        self.assertEqual(self.ver("10.129.13.43", "esto no es una tabla\n")["avisos"], [])

    def test_avisa_de_las_exclusiones_que_no_quitan_nada(self):
        aviso, = self.ver("acme.com", evitar="pagos.acme.com")["avisos"]
        self.assertIn("pagos.acme.com", aviso)

    def test_avisa_si_a_un_dominio_le_falta_el_final(self):
        aviso, = self.ver("acme otro")["avisos"]
        self.assertIn("acme, otro", aviso)
        self.assertIn("acme.com", aviso)
        self.assertEqual(self.ver("localhost")["avisos"], [])

    def test_ensena_como_mirar_mas_si_lo_escrito_se_queda_corto(self):
        self.assertIn("escribe acme.com", self.ver("https://acme.com/")["avisos"][0])
        self.assertIn("escribe acme.com", self.ver("www.acme.com")["avisos"][0])
        self.assertEqual(self.ver("https://acme.com/ acme.com")["avisos"], [])


if __name__ == "__main__":
    unittest.main()
