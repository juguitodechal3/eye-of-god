"""Hablar con el dios desde la ventana: quién contesta, cómo se calla y qué se recuerda."""

import os
import shutil
import threading
import time
import unittest
from unittest import mock

from ojodedios import gustos
from ojodedios.oraculo import motores
from ojodedios.oraculo.motores import ErrorOraculo, Motor
from tests.test_oraculo import con_todo
from tests.test_servidor import ConServidor


class ConDios(ConServidor):
    """`habla` es lo que dice la IA de mentira: recibe la charla entera y puede esperar a que le abran la `puerta`."""

    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.object(gustos, "FICHERO", self.t.raiz.with_name("gustos.json")))
        self.id = self.escanear()
        self.carpeta = self.t.raiz / self.id
        con_todo().guardar(self.carpeta / "estado.json")
        self.puerta, self.charlas, self.callados = threading.Event(), [], []
        self.enterContext(mock.patch.dict(motores.MOTORES, claude=Motor("La de mentira", "No va a ningún sitio.", self.habla)))

    def habla(self, sistema, datos, charla, modelo, callar):
        self.charlas.append(charla)
        yield "Uno "
        while not self.puerta.wait(0.01):
            if callar.is_set():
                self.callados.append(charla[-1])
                return
        yield f"dos {len(self.charlas)}"

    def con_ia(self):
        gustos.cambiar({"voz": "claude", "dios": "kratos"})

    def preguntar(self, pregunta="", id_=None):
        return self.api("POST", "preguntar", {"id": id_ or self.id, "pregunta": pregunta})

    def dicho(self, id_=None):
        estado, r = self.api("GET", f"dicho?id={id_ or self.id}")
        self.assertEqual(estado, 200, r)
        return r

    def hasta(self, mira, id_=None):
        fin = time.monotonic() + 5
        while not mira(r := self.dicho(id_)):
            self.assertLess(time.monotonic(), fin, r)
            time.sleep(0.01)
        return r

    def contestado(self, id_=None):
        return self.hasta(lambda r: not r["piensa"], id_)["turnos"]


class Hablar(ConDios):
    def test_sin_ia_cuenta_lo_que_ha_visto_con_los_nombres_de_verdad(self):
        self.assertEqual(self.dicho(), {"turnos": [], "piensa": False})
        self.assertEqual(self.preguntar()[0], 200)
        turno, = self.contestado()
        self.assertEqual((turno["quien"], turno["pregunta"], turno["error"]), ("Zeus", "", ""))
        self.assertIn("h0.acme.com", turno["dicho"])
        self.assertNotIn("Rayo#77x", turno["dicho"])

    def test_se_ve_lo_que_lleva_dicho_mientras_piensa(self):
        self.con_ia()
        self.preguntar("¿y ahora?")
        r = self.hasta(lambda r: r["turnos"] and r["turnos"][0]["dicho"])
        self.assertEqual((r["piensa"], r["turnos"][0]["dicho"].strip(), r["turnos"][0]["quien"]), (True, "Uno", "Kratos"))
        self.puerta.set()
        self.assertEqual([t["dicho"] for t in self.contestado()], ["Uno dos 1"])

    def test_recuerda_lo_hablado_de_ese_escaneo_y_no_lo_de_otro(self):
        self.con_ia()
        self.puerta.set()
        otro = self.escanear()
        self.preguntar("primera")
        self.contestado()
        self.preguntar("segunda")
        self.assertEqual([t["pregunta"] for t in self.contestado()], ["primera", "segunda"])
        self.assertEqual(self.charlas[1], ["primera", "Uno dos 1", "segunda"])
        self.preguntar("tercera", otro)
        self.contestado(otro)
        self.assertEqual(self.charlas[2], ["tercera"])

    def test_lo_que_no_se_pudo_contestar_no_se_le_recuerda(self):
        self.con_ia()
        self.puerta.set()
        with mock.patch.dict(motores.MOTORES, claude=Motor("Rota", "", self.rota)):
            self.preguntar("primera")
            turno, = self.contestado()
        self.assertEqual((turno["dicho"], turno["error"]), ("", "Se ha roto. Haz esto."))
        self.preguntar("segunda")
        self.contestado()
        self.assertEqual(self.charlas, [["segunda"]])

    @staticmethod
    def rota(*_):
        raise ErrorOraculo("Se ha roto. Haz esto.")
        yield

    def test_un_fallo_de_dentro_no_ensena_las_tripas_ni_deja_pensando(self):
        def revienta(*_):
            raise RuntimeError("detalle interno")
            yield
        self.con_ia()
        with mock.patch.dict(motores.MOTORES, claude=Motor("Rota", "", revienta)), self.assertLogs("eyeofgod") as registro:
            self.preguntar("hola")
            turno, = self.contestado()
        self.assertIn("detalle interno", registro.output[0])
        self.assertRegex(turno["error"], r"^\S.{10,}\.$")
        self.assertNotIn("detalle", turno["error"])


class Callar(ConDios):
    def test_se_queda_con_lo_que_llevaba_dicho(self):
        self.con_ia()
        self.preguntar("hola")
        self.hasta(lambda r: r["turnos"][0]["dicho"])
        self.assertEqual(self.api("POST", "callar", {}), (200, {}))
        turno, = self.contestado()
        self.assertEqual((turno["dicho"].strip(), turno["error"], self.callados), ("Uno", "", ["hola"]))
        self.assertEqual(self.api("POST", "callar", {}), (200, {}))  # callar a quien ya calla no es un error

    def test_una_pregunta_nueva_corta_la_anterior(self):
        self.con_ia()
        self.preguntar("larga")
        self.hasta(lambda r: r["turnos"][0]["dicho"])
        self.preguntar("corta")
        self.puerta.set()
        turnos = self.contestado()
        self.assertEqual(([t["pregunta"] for t in turnos], self.callados, turnos[1]["dicho"]), (["larga", "corta"], ["larga"], "Uno dos 2"))

    def test_al_cerrar_el_programa_se_calla(self):
        self.con_ia()
        self.preguntar("hola")
        self.hasta(lambda r: r["turnos"][0]["dicho"])
        self.s.charla.cerrar()
        self.assertEqual(self.callados, ["hola"])


class Puertas(ConDios):
    def test_solo_se_habla_de_un_escaneo_que_exista(self):
        for malo in ("../../etc", "", None, 7):
            with self.subTest(malo):
                self.assertEqual(self.api("POST", "preguntar", {"id": malo, "pregunta": "hola"})[0], 400)
        self.assertEqual(self.api("GET", "dicho?id=../../etc")[0], 400)
        self.assertEqual(self.api("GET", "dicho")[0], 400)

    def test_una_pregunta_tiene_que_ser_un_texto_y_caber(self):
        for mala in (7, ["x"], "x" * 2001):
            with self.subTest(type(mala)):
                self.assertEqual(self.preguntar(mala)[0], 400)

    def test_si_no_habla_nadie_no_contesta(self):
        gustos.cambiar({"voz": "nada"})
        estado, r = self.preguntar()
        self.assertEqual(estado, 400)
        self.assertIn("Personalizar", r["error"])

    def test_dice_quien_puede_pensar_adonde_va_y_que_falta(self):
        with mock.patch.dict(motores.MOTORES, claude=Motor("Claude", "Va a Anthropic.", self.habla, lambda: "Falta el programa.")):
            estado, r = self.api("GET", "voces")
        self.assertEqual(estado, 200)
        self.assertEqual(set(r["voces"]), set(gustos.VALEN["voz"]) - {"nada"})
        self.assertEqual(r["voces"]["claude"], {"llega": "Va a Anthropic.", "falta": "Falta el programa."})
        self.assertEqual(r["voces"]["reglas"]["falta"], "")


if __name__ == "__main__":
    unittest.main()
