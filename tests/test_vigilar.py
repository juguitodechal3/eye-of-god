"""Repetir un escaneo cada cierto tiempo con un temporizador del usuario, y avisar solo de lo nuevo."""

import os
import shutil
import subprocess
import unittest
from unittest import mock

from ojodedios import vigilar
from ojodedios.modelo import Estado
from tests.laboratorio import carpeta_temporal
from tests.test_cli import ojo
from tests.test_despues import fallo, hecho


class Base(unittest.TestCase):
    """Con un systemd y un avisador de mentira: el de verdad no se toca."""

    def setUp(self):
        self.casa = carpeta_temporal(self)
        self.dicho = self.casa / "dicho.txt"
        bin_ = self.casa / "bin"
        bin_.mkdir()
        self.falso(bin_ / "systemctl", 'case "$*" in *show*) echo "NextElapseUSecRealtime=Wed 2026-12-30 18:00:00 CET"; echo "Result=success";; esac')
        self.falso(bin_ / "notify-send")
        self.enterContext(mock.patch.dict(os.environ, {"PATH": f"{bin_}:{os.environ['PATH']}", "XDG_CONFIG_HOME": str(self.casa / "mis ajustes")}))
        self.unidades = self.casa / "mis ajustes/systemd/user"
        carpeta = self.casa / 'mis "alcances" al 100% $HOME'
        carpeta.mkdir()
        self.alcance = carpeta / "acmé.txt"
        self.alcance.write_text("@programa: Acmé S.A.\n@autorizacion: es mío\nacme.test\n")

    def falso(self, ruta, cuerpo="", codigo=0):
        ruta.write_text(f'#!/bin/sh\nprintf "%s\\n" "$(basename "$0") $*" >> "{self.dicho}"\n{cuerpo}\nexit {codigo}\n')
        ruta.chmod(0o755)

    @property
    def dichas(self):
        return self.dicho.read_text().splitlines() if self.dicho.exists() else []


class Vigilar(Base):
    def test_escribe_sus_dos_ficheros_y_los_enciende(self):
        codigo, salida, errores = ojo("vigilar", self.alcance, "--cada", "6h")
        self.assertEqual(codigo, 0, errores)
        self.assertEqual(sorted(f.name for f in self.unidades.iterdir()), ["eyeofgod-acme-s-a.service", "eyeofgod-acme-s-a.timer"])
        servicio, reloj = ((self.unidades / f"eyeofgod-acme-s-a.{x}").read_text() for x in ("service", "timer"))
        self.assertIn("OnCalendar=*-*-* 00/6:00:00", reloj)
        self.assertIn("Persistent=true", reloj)
        self.assertRegex(servicio, r"(?m)^ExecStart=.* escanear .*--avisar$")
        self.assertIn(r'mis \"alcances\" al 100%% $$HOME', servicio)
        for prohibida in ("--formularios", "--tocar", "--profundo"):
            self.assertNotIn(prohibida, servicio)
        self.assertIn("systemctl --user enable --now eyeofgod-acme-s-a.timer", self.dichas)
        for fichero in self.unidades.iterdir():
            self.assertIn(str(fichero), salida)

    @unittest.skipUnless(shutil.which("systemd-analyze"), "sin systemd")
    def test_systemd_entiende_los_ficheros(self):
        ojo("vigilar", self.alcance)
        r = subprocess.run(["systemd-analyze", "--user", "verify", "--man=no", *map(str, self.unidades.iterdir())], capture_output=True, text=True, timeout=30)
        self.assertEqual((r.returncode, [l for l in r.stderr.splitlines() if "eyeofgod" in l]), (0, []), r.stderr)

    def test_ensena_lo_que_se_vigila_y_deja_de_hacerlo(self):
        self.assertIn("No se vigila nada", ojo("vigilar")[1])
        ojo("vigilar", self.alcance)
        self.assertRegex(ojo("vigilar")[1], r"Acmé S\.A\..*cada día.*2026-12-30 18:00")
        ajeno = self.unidades / "eyeofgod-otra.txt"
        ajeno.write_text("mío")
        self.assertEqual(ojo("vigilar", self.alcance, "--dejar")[0], 0)
        self.assertIn("systemctl --user disable --now eyeofgod-acme-s-a.timer", self.dichas)
        self.assertEqual([f.name for f in self.unidades.iterdir()], ["eyeofgod-otra.txt"])
        self.assertIn("No se vigilaba", ojo("vigilar", self.alcance, "--dejar")[1])

    def test_se_puede_dejar_aunque_el_alcance_ya_no_este(self):
        ojo("vigilar", self.alcance)
        self.alcance.unlink()
        self.assertRegex(ojo("vigilar")[1], "falta")
        self.assertEqual(ojo("vigilar", self.alcance, "--dejar")[0], 0)
        self.assertEqual(list(self.unidades.iterdir()), [])

    def test_no_vigila_lo_que_no_se_puede_escanear(self):
        for texto in ("acme.test\n", "@autorizacion: sí\n"):
            self.alcance.write_text(texto)
            self.assertEqual(ojo("vigilar", self.alcance)[0], 2)
        self.assertEqual(ojo("vigilar", self.casa / "no-existe.txt")[0], 2)
        self.assertEqual(ojo("vigilar", self.alcance, "--cada", "5m")[0], 2)
        self.assertFalse(self.unidades.exists())

    def test_sin_systemd_da_la_linea_de_cron(self):
        self.falso(self.casa / "bin/systemctl", codigo=1)
        codigo, _, errores = ojo("vigilar", self.alcance, "--cada", "12h")
        self.assertEqual(codigo, 2)
        self.assertRegex(errores, r"0 \*/12 \* \* \* .*escanear")
        self.assertIn(r"100\%", errores)
        self.assertFalse(self.unidades.exists() and list(self.unidades.iterdir()))


class Avisar(Base):
    def test_un_aviso_con_lo_nuevo_y_sin_direcciones(self):
        e = hecho(fallo(ruta="/x?token=s3creto"), fallo("cors", "/", "", "media"))
        e.anterior = "2026-12-01T10:00:00+01:00"
        for h in e.hallazgos.values():
            h.nuevo = True
        vigilar.avisar(e, self.casa / "x")
        self.assertEqual(len(self.dichas), 1)
        self.assertRegex(self.dichas[0], r"notify-send .*Acme.*2 fallos nuevos.*Fallo inyeccion-sql")
        self.assertNotRegex(self.dichas[0], "s3creto|https?://")

    def test_sin_novedades_calla(self):
        e = hecho(fallo())
        e.anterior = "2026-12-01T10:00:00+01:00"
        vigilar.avisar(e, self.casa / "x")
        self.assertEqual(self.dichas, [])

    def test_el_primero_solo_dice_que_ha_terminado(self):
        vigilar.avisar(hecho(fallo()), self.casa / "x")
        self.assertEqual(len(self.dichas), 1)
        self.assertIn("1 fallo", self.dichas[0])

    def test_sin_avisador_no_pasa_nada(self):
        with mock.patch.dict(os.environ, PATH=str(self.casa)):
            vigilar.avisar(hecho(fallo()), self.casa / "x")
        vigilar.avisar(Estado("x"), self.casa / "x")


if __name__ == "__main__":
    unittest.main()
