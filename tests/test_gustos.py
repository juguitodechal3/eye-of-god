"""Lo que se elige en «Personalizar»: se guarda, se vuelve a leer y nunca estropea nada."""

import dataclasses
import json
import threading
import unittest
from unittest import mock

from ojodedios import gustos
from ojodedios.gustos import AZAR, SUYOS, Gustos
from ojodedios.panteon import DIOSES
from tests.laboratorio import carpeta_temporal


class ConFichero(unittest.TestCase):
    def setUp(self):
        self.fichero = carpeta_temporal(self) / "gustos.json"
        self.enterContext(mock.patch.object(gustos, "FICHERO", self.fichero))

    def escrito(self, contenido):
        self.fichero.write_text(contenido if isinstance(contenido, str) else json.dumps(contenido), encoding="utf-8")
        return gustos.cargar()


class Guardar(ConFichero):
    def test_sin_fichero_es_como_venia_y_no_se_crea_solo(self):
        self.assertEqual(gustos.cargar(), Gustos())
        self.assertEqual((Gustos().dios, Gustos().intro, Gustos().silencio, Gustos().avisos), ("zeus", True, False, False))
        self.assertFalse(self.fichero.exists())

    def test_lo_que_se_cambia_se_queda_y_lo_demas_no_se_toca(self):
        self.assertEqual(gustos.cambiar({"dios": "kratos"}), Gustos(dios="kratos"))
        self.assertEqual(gustos.cambiar({"volumen": 30, "musica": False}), Gustos(dios="kratos", volumen=30, musica=False))
        self.assertEqual(gustos.cargar(), Gustos(dios="kratos", volumen=30, musica=False))

    def test_solo_lo_lee_quien_lo_escribio(self):
        gustos.cambiar({"lema": "Uno mío"})
        self.assertEqual(self.fichero.stat().st_mode & 0o777, 0o600)

    def test_todo_vuelve_tal_cual(self):
        otros = Gustos(dios="odin", colores="hades", letras="griego", aspecto="render", kratos="nordico", cinematica="eclipse", tormenta="desatada", halo="ñandú", lema="Ξίφος, ¿y qué?", intro=False, silencio=True, musica=False, truenos=False, avisos=True, volumen=0, voz="ollama", modelo="llama3.2:latest")
        for campo in dataclasses.fields(Gustos):
            self.assertNotEqual(getattr(otros, campo.name), getattr(Gustos(), campo.name), "que ninguno se quede sin probar")
        self.assertEqual(gustos.cambiar(dataclasses.asdict(otros)), otros)
        self.assertEqual(gustos.cargar(), otros)

    def test_dos_cambios_a_la_vez_no_se_pisan(self):
        cambios = [{"dios": "hades"}, {"volumen": 5}, {"letras": "binario"}, {"aspecto": "render"}, {"kratos": "nordico"}, {"cinematica": "grieta"}, {"tormenta": "calma"}, {"avisos": True}, {"lema": "a"}, {"halo": "b"}, {"intro": False}]
        hilos = [threading.Thread(target=gustos.cambiar, args=(c,)) for c in cambios]
        for h in hilos:
            h.start()
        for h in hilos:
            h.join()
        self.assertEqual(gustos.cargar(), Gustos(dios="hades", volumen=5, letras="binario", aspecto="render", kratos="nordico", cinematica="grieta", tormenta="calma", avisos=True, lema="a", halo="b", intro=False))


class Validar(ConFichero):
    def test_lo_que_no_vale_se_dice_y_no_se_guarda_nada(self):
        for malo in ({"dios": "thor"}, {"dios": None}, {"dios": ["zeus"]}, {"colores": "verde"}, {"colores": AZAR}, {"letras": ""}, {"aspecto": "3d"}, {"aspecto": 1}, {"kratos": "viejo"}, {"kratos": True}, {"cinematica": "laser"}, {"cinematica": 2}, {"tormenta": 3}, {"volumen": 101}, {"volumen": -1}, {"volumen": "70"},
                     {"volumen": True}, {"volumen": 7.5}, {"volumen": float("nan")}, {"intro": 1}, {"silencio": "no"}, {"halo": 7}, {"lema": "x" * 500}, {"nada": 1}, {"__class__": 1}, {"dios": "kratos", "volumen": 1000}):
            with self.subTest(malo):
                with self.assertRaises(ValueError) as fallo:
                    gustos.cambiar(malo)
                self.assertGreater(len(str(fallo.exception)), 10)
        self.assertFalse(self.fichero.exists())

    def test_las_palabras_se_guardan_limpias(self):
        self.assertEqual(gustos.cambiar({"halo": "  dos \n palabras\x1b[31m "}).halo, "dos palabras[31m")
        self.assertEqual(gustos.cambiar({"halo": " \t "}).halo, "")

    def test_un_fichero_roto_no_impide_abrir(self):
        for contenido in ("", "{", "[]", "7", "null", '"zeus"', "[" * 100_000, "\ud800".encode("utf-8", "surrogatepass").decode("latin-1")):
            with self.subTest(contenido[:10]):
                self.assertEqual(self.escrito(contenido), Gustos())
        self.fichero.write_bytes(b"\xff\xfe{")
        self.assertEqual(gustos.cargar(), Gustos())

    def test_de_un_fichero_tocado_a_mano_vale_lo_que_este_bien(self):
        self.assertEqual(self.escrito({"dios": "thor", "volumen": 20, "musica": "sí", "letras": "griego", "de otra versión": 1}), Gustos(volumen=20, letras="griego"))


class Elegido(ConFichero):
    def test_mira_el_que_se_elige_con_sus_colores(self):
        for clave, dios in DIOSES.items():
            self.assertEqual((Gustos(dios=clave).mira, Gustos(dios=clave).paleta), (clave, dios))

    def test_se_pueden_coger_los_colores_de_otro(self):
        g = Gustos(dios="kratos", colores="odin")
        self.assertEqual((g.mira, g.paleta), ("kratos", DIOSES["odin"]))

    def test_al_azar_es_uno_de_verdad_y_no_cambia_mientras_el_programa_esta_abierto(self):
        g = Gustos(dios=AZAR)
        self.assertIn(g.mira, DIOSES)
        self.assertEqual(len({Gustos(dios=AZAR).mira for _ in range(50)}), 1)
        self.assertEqual(g.paleta, DIOSES[g.mira])
        self.assertEqual(g.colores, SUYOS)


if __name__ == "__main__":
    unittest.main()
