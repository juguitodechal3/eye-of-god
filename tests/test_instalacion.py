"""El programa en el menú del escritorio. Todo ocurre en una carpeta personal de mentira."""

import os
import shutil
import subprocess
import time
import unittest
from unittest import mock

from ojodedios.informe import texto
from ojodedios.programa import ID, instalacion
from tests.laboratorio import carpeta_temporal
from tests.test_cli import ojo


class Base(unittest.TestCase):
    """La ruta del programa lleva todo lo que puede estropear una entrada de menú."""

    def setUp(self):
        self.casa = carpeta_temporal(self)
        self.enterContext(mock.patch.dict(os.environ, {"HOME": str(self.casa), "PATH": f"{self.casa / '.local/bin'}:{os.environ['PATH']}"}))
        os.environ.pop("XDG_DATA_HOME", None)
        self.poner_en(carpeta_temporal(self) / 'Con espacios, "comillas", $HOME, `date` y \\barra')
        self.menu = self.casa / f".local/share/applications/{ID}.desktop"
        self.icono = self.casa / f".local/share/icons/hicolor/scalable/apps/{ID}.svg"
        self.enlace = self.casa / ".local/bin/eyeofgod"

    def poner_en(self, carpeta):
        """Un programa que solo apunta cómo lo han llamado."""
        carpeta.mkdir()
        self.programa = carpeta / "eyeofgod"
        self.programa.write_text(f'#!/bin/sh\nprintf "%s\\n" "$0" "$@" > "{self.casa}/llamada"\n')
        self.programa.chmod(0o755)
        for modulo in (texto, instalacion):
            self.enterContext(mock.patch.object(modulo, "PROGRAMA", self.programa))

    def ficheros(self):
        return sorted(f for f in self.casa.rglob("*") if not f.is_dir())


class Instalar(Base):
    def test_escribe_solo_tres_cosas_y_dice_cuales(self):
        codigo, salida, errores = ojo("instalar")
        self.assertEqual((codigo, errores), (0, ""))
        self.assertEqual(self.ficheros(), sorted([self.menu, self.icono, self.enlace]))
        for escrito in self.ficheros():
            self.assertIn(str(escrito), salida)
        self.assertIn("eyeofgod desinstalar", salida)
        self.assertEqual(self.enlace.resolve(), self.programa)
        self.assertTrue(self.icono.read_text().startswith("<svg"))

    @unittest.skipUnless(shutil.which("desktop-file-validate"), "hace falta desktop-file-validate")
    def test_la_entrada_cumple_la_norma(self):
        ojo("instalar")
        self.assertEqual(subprocess.run(["desktop-file-validate", self.menu], capture_output=True, text=True).stdout, "")

    @unittest.skipUnless(shutil.which("gio"), "hace falta gio")
    def test_el_escritorio_la_sabe_lanzar(self):
        ojo("instalar")
        subprocess.run(["gio", "launch", self.menu], check=True, capture_output=True, timeout=20, env=os.environ | {"DBUS_SESSION_BUS_ADDRESS": "disabled:"})
        llamada, fin = self.casa / "llamada", time.monotonic() + 5
        while not (llamada.exists() and llamada.read_text().endswith("abrir\n")) and time.monotonic() < fin:
            time.sleep(0.02)
        self.assertEqual(llamada.read_text(), f"{self.programa}\nabrir\n")

    def test_un_tanto_por_ciento_no_se_toma_por_una_clave_del_escritorio(self):
        self.poner_en(carpeta_temporal(self) / "al 100%")
        ojo("instalar")
        self.assertIn(f'Exec="{self.programa.parent}%/eyeofgod" abrir', self.menu.read_text())

    def test_la_ventana_y_la_entrada_se_reconocen_por_el_mismo_nombre(self):
        ojo("instalar")
        self.assertLessEqual({f"Icon={ID}", f"StartupWMClass={ID}", "Name=Eye of God", "Terminal=false"}, set(self.menu.read_text().splitlines()))

    def test_si_se_mueve_la_carpeta_basta_con_repetirlo(self):
        ojo("instalar")
        shutil.rmtree(self.programa.parent)
        self.poner_en(carpeta_temporal(self) / "otro sitio")
        self.assertEqual(ojo("instalar")[0], 0)
        self.assertEqual(self.enlace.resolve(), self.programa)
        self.assertIn("otro sitio", self.menu.read_text())
        self.assertEqual(len(self.ficheros()), 3)

    def test_no_pisa_una_orden_de_otro_que_se_llame_igual(self):
        self.enlace.parent.mkdir(parents=True)
        self.enlace.write_text("de otro")
        codigo, salida, _ = ojo("instalar")
        self.assertEqual((codigo, self.enlace.read_text()), (0, "de otro"))
        self.assertRegex(salida, f"{self.enlace}.* no es de este programa")
        self.assertIn(str(self.programa), salida)  # con qué escribirlo entonces
        ojo("desinstalar")
        self.assertEqual(self.ficheros(), [self.enlace])

    def test_avisa_si_la_terminal_no_lo_va_a_encontrar(self):
        with mock.patch.dict(os.environ, {"PATH": "/usr/bin:/bin"}):
            salida = ojo("instalar")[1]
        self.assertRegex(salida, r"\.local/bin.*PATH")
        self.assertNotIn("PATH", ojo("instalar")[1])

    def test_respeta_donde_guarda_el_escritorio_sus_cosas(self):
        otra = carpeta_temporal(self)
        with mock.patch.dict(os.environ, {"XDG_DATA_HOME": str(otra)}):
            ojo("instalar")
            self.assertTrue((otra / f"applications/{ID}.desktop").exists())
            ojo("desinstalar")
        self.assertEqual([f for f in otra.rglob("*") if not f.is_dir()] + self.ficheros(), [])


class Desinstalar(Base):
    def test_quita_lo_suyo_y_nada_mas(self):
        ajeno = self.menu.with_name("otro.desktop")
        ajeno.parent.mkdir(parents=True)
        ajeno.write_text("de otro")
        ojo("instalar")
        codigo, salida, _ = ojo("desinstalar")
        self.assertEqual((codigo, self.ficheros()), (0, [ajeno]))
        self.assertIn(str(self.menu), salida)
        self.assertIn("resultados", salida)  # que siguen donde estaban
        self.assertFalse((self.casa / ".local/share/icons").exists())
        self.assertTrue(self.programa.exists())

    def test_si_no_estaba_lo_dice(self):
        self.assertEqual(ojo("desinstalar")[:2], (0, "No estaba instalado.\n"))


if __name__ == "__main__":
    unittest.main()
