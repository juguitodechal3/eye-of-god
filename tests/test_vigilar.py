"""Repetir un escaneo cada cierto tiempo con un temporizador del usuario, y avisar solo de lo nuevo."""

import json
import os
import shutil
import socket
import subprocess
import threading
import unittest
from unittest import mock

from ojodedios import escaneo, vigilar
from ojodedios.modelo import Estado
from ojodedios.motor import Fase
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


class AvisoFuera(Base):
    """El de Discord, Slack o Telegram. El temporizador no hereda nada de la terminal desde la que se enciende: hay que dejárselo escrito."""
    WEBHOOK = "https://discord.com/api/webhooks/1/s3creto%20#x"

    def con(self, **entorno):
        self.enterContext(mock.patch.dict(os.environ, entorno))

    @property
    def guardado(self):
        return self.unidades / "eyeofgod-acme-s-a.env"

    def test_el_temporizador_tambien_sabe_adonde_avisar(self):
        self.con(EYEOFGOD_WEBHOOK=self.WEBHOOK, EYEOFGOD_TELEGRAM_CHAT="-100123")
        codigo, salida, errores = ojo("vigilar", self.alcance)
        self.assertEqual(codigo, 0, errores)
        self.assertEqual(self.guardado.read_text(), f"EYEOFGOD_WEBHOOK={self.WEBHOOK}\nEYEOFGOD_TELEGRAM_CHAT=-100123\n")
        self.assertEqual(self.guardado.stat().st_mode & 0o777, 0o600)
        self.assertIn(f"\nEnvironmentFile=-{self.guardado}\n", (self.unidades / "eyeofgod-acme-s-a.service").read_text())
        self.assertIn(str(self.guardado), salida)
        for fichero in ("service", "timer"):  # esos los puede leer cualquiera del equipo
            self.assertNotIn("s3creto", (self.unidades / f"eyeofgod-acme-s-a.{fichero}").read_text())
        self.assertNotIn("s3creto", salida + errores)
        self.assertIn(str(self.guardado), ojo("vigilar", self.alcance, "--dejar")[1])
        self.assertEqual(list(self.unidades.iterdir()), [])

    def test_cambiar_cada_cuanto_no_lo_pierde(self):
        with mock.patch.dict(os.environ, EYEOFGOD_WEBHOOK=self.WEBHOOK):
            ojo("vigilar", self.alcance)
        self.assertEqual(ojo("vigilar", self.alcance, "--cada", "6h")[0], 0)
        self.assertIn(self.WEBHOOK, self.guardado.read_text())

    def test_mal_escrito_se_dice_al_encender(self):
        for malo in ("discord.com/api/webhooks/1/s3creto", "https://", "https://[1/s3creto", "https://a.test/s3creto\nPATH=/tmp", "ftp://a.test/s3creto"):
            with self.subTest(malo):
                self.con(EYEOFGOD_WEBHOOK=malo)
                codigo, _, errores = ojo("vigilar", self.alcance)
                self.assertEqual(codigo, 2)
                self.assertIn("EYEOFGOD_WEBHOOK", errores)
                self.assertNotIn("s3creto", errores)
                self.assertFalse(self.unidades.exists() and list(self.unidades.iterdir()))

    def contesta(self, respuesta: bytes) -> str:
        """La dirección de uno que contesta eso a todo."""
        puerta = socket.create_server(("127.0.0.1", 0))
        def atender():
            while True:
                try:
                    c, _ = puerta.accept()
                except OSError:
                    return
                with c:
                    c.recv(65_536)
                    c.sendall(respuesta)
        hilo = threading.Thread(target=atender)
        hilo.start()
        self.addCleanup(hilo.join)
        self.addCleanup(puerta.close)
        self.addCleanup(lambda: puerta.shutdown(socket.SHUT_RDWR))
        return f"http://127.0.0.1:{puerta.getsockname()[1]}/s3creto"

    def test_lo_que_conteste_no_para_nada_y_si_no_llega_se_dice(self):
        bien = b"HTTP/1.1 204 No Content\r\n\r\n"
        for contesta, llega in ((bien, True), (b"", False), (b"hola\r\n\r\n", False), (b"HTTP/1.1 500 No\r\n\r\n", False), (b"HTTP/1.1 nada\r\n\r\n", False)):
            with self.subTest(contesta):
                self.con(EYEOFGOD_WEBHOOK=self.contesta(contesta))
                dicho = vigilar.avisar(hecho(fallo()), self.casa / "x")
                self.assertEqual(dicho == "", llega, dicho)
                self.assertNotIn("s3creto", dicho)
        for mala in ("https://[1/x", "http://a b/", "http://ñ\u3002.test:x/", "nada", "http://127.0.0.1:1/"):
            with self.subTest(mala):
                self.con(EYEOFGOD_WEBHOOK=mala)
                self.assertIn("EYEOFGOD_WEBHOOK", vigilar.avisar(hecho(fallo()), self.casa / "x"))

    def test_con_varios_alcances_se_escanean_todos_aunque_el_aviso_falle(self):
        self.con(EYEOFGOD_WEBHOOK=self.contesta(b"hola\r\n\r\n"))
        otro = self.alcance.with_name("otro.txt")
        otro.write_text("@programa: Otro\n@autorizacion: es mío\notro.test\n")
        with mock.patch.object(escaneo, "FASES", [Fase("a", "Corta", lambda ctx: "listo")]):
            codigo, salida, errores = ojo("escanear", self.alcance, otro, "--avisar", "--salida", self.casa / "resultados")
        self.assertEqual(codigo, 0, errores)
        self.assertEqual(len(list((self.casa / "resultados").glob("*/*/informe.html"))), 2)
        self.assertEqual(salida.count("EYEOFGOD_WEBHOOK"), 2)

    def test_a_cada_uno_en_su_formato(self):
        self.con(EYEOFGOD_TELEGRAM_CHAT="-100123")
        for sitio, espera in (("discord.com", {"content": "T\nx"}), ("hooks.slack.com", {"text": "T\nx"}), ("api.telegram.org", {"chat_id": "-100123", "text": "T\nx"}),
                              ("discord.com.malo.test", {"text": "T\nx", "title": "T", "body": "x"}), ("avisos.acme.test", {"text": "T\nx", "title": "T", "body": "x"})):
            self.assertEqual(json.loads(json.dumps(vigilar.para_webhook(sitio, "T", "x"))), espera)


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
