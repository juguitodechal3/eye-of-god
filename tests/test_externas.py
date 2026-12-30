import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from ojodedios import externas
from ojodedios.externas import ejecutar, parar_todo
from ojodedios.ritmo import Cancelado
from tests.laboratorio import carpeta_temporal


def python(codigo):
    return [sys.executable, "-c", codigo]


def vivo(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0] != "Z"
    except (FileNotFoundError, ProcessLookupError):  # el segundo, si muere entre abrir y leer
        return False


class Ejecutar(unittest.TestCase):
    def test_devuelve_salida_error_y_codigo(self):
        s = ejecutar(python("import sys; print('hola'); print('mal', file=sys.stderr); sys.exit(3)"), 10, threading.Event())
        self.assertEqual((s.texto, s.error, s.codigo, s.agotada), ("hola\n", "mal\n", 3, False))

    def test_no_deja_escribir_mas_de_lo_que_cabe(self):
        """Quien sirve los ficheros puede mandar más de lo que dijo, y donde se guardan suele ser la memoria del equipo."""
        copia = carpeta_temporal(self) / "copia"
        s = ejecutar(python(f"f = open({str(copia)!r}, 'wb', 0)\nfor _ in range(50): f.write(bytes(100_000))\nprint('todo')"), 10, threading.Event(), cabe=1_000_000)
        self.assertEqual((copia.stat().st_size, s.texto), (1_000_000, ""))
        self.assertNotEqual(s.codigo, 0)

    def test_al_agotar_el_tiempo_mata_tambien_a_los_hijos_y_conserva_la_salida(self):
        codigo = "import subprocess,sys; print('antes', flush=True); subprocess.run(['sleep','30'])"
        inicio = time.monotonic()
        s = ejecutar(python(codigo), 0.6, threading.Event())
        self.assertLess(time.monotonic() - inicio, 3)
        self.assertEqual((s.texto, s.agotada), ("antes\n", True))

    def test_cancelar_detiene_el_programa(self):
        cancelado = threading.Event()
        threading.Timer(0.2, cancelado.set).start()
        with self.assertRaises(Cancelado):
            ejecutar(["sleep", "30"], 60, cancelado)

    def test_entrega_cada_linea_en_cuanto_sale(self):
        codigo = "import sys,time; print('uno', flush=True); print('av', file=sys.stderr, flush=True); print('do', end='', flush=True); time.sleep(.6); print('s'); print('fin', end='')"
        llegadas, avisos, inicio = [], [], time.monotonic()
        s = ejecutar(python(codigo), 10, threading.Event(), lambda l: llegadas.append((l, time.monotonic() - inicio)), avisos.append)
        self.assertEqual([l for l, _ in llegadas], ["uno", "dos", "fin"])
        self.assertEqual((avisos, s.texto), (["av"], "uno\ndos\nfin"))
        self.assertGreater(llegadas[1][1] - llegadas[0][1], 0.3)

    def test_entrega_tambien_lo_que_se_separa_sin_saltos_de_linea(self):
        """ffuf escribe por dónde va en una sola línea sin fin."""
        avisos = []
        ejecutar(python("import sys,time; [(sys.stderr.write(f':: {i} ::'), sys.stderr.flush(), time.sleep(.2)) for i in range(4)]"), 10, threading.Event(),
                 None, lambda t: avisos.append((t.strip(), time.monotonic())), b"::")
        numeros = [(t, cuando) for t, cuando in avisos if t]
        self.assertEqual([t for t, _ in numeros], ["0", "1", "2", "3"])
        self.assertGreater(numeros[-1][1] - numeros[0][1], 0.3)

    def test_al_cancelar_entrega_lo_que_ya_habia_salido(self):
        cancelado, lineas = threading.Event(), []
        with self.assertRaises(Cancelado):
            ejecutar(python("import time; print('antes', flush=True); time.sleep(30)"), 60, cancelado, lambda l: (lineas.append(l), cancelado.set()))
        self.assertEqual(lineas, ["antes"])

    def test_parar_todo_mata_incluso_a_quien_ignora_el_aviso(self):
        with tempfile.TemporaryDirectory() as carpeta:
            listo = Path(carpeta) / "listo"
            terco = python(f"import pathlib,signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); pathlib.Path({str(listo)!r}).touch(); time.sleep(30)")
            hilo = threading.Thread(target=ejecutar, args=(terco, 60, threading.Event()), daemon=True)
            hilo.start()
            while not listo.exists():
                time.sleep(0.02)
            parar_todo()
            hilo.join(1)
            self.assertFalse(hilo.is_alive())

    @unittest.skipUnless(shutil.which("setpriv"), "hace falta setpriv, de util-linux")
    def test_si_matan_al_ojo_sin_avisar_el_programa_muere_con_el(self):
        with tempfile.TemporaryDirectory() as carpeta:
            apunte = Path(carpeta) / "pid"
            hijo = f"import os,pathlib,time; pathlib.Path({str(apunte)!r}).write_text(str(os.getpid())); time.sleep(30)"
            ojo = subprocess.Popen(python(f"import sys,threading; from ojodedios.externas import ejecutar; ejecutar([sys.executable, '-c', {hijo!r}], 60, threading.Event())"))
            while not apunte.exists() or not apunte.read_text():
                time.sleep(0.02)
            ojo.kill()
            ojo.wait()
            pid = int(apunte.read_text())
            limite = time.monotonic() + 2
            while vivo(pid) and time.monotonic() < limite:
                time.sleep(0.02)
            sigue = vivo(pid)
            if sigue:
                os.kill(pid, signal.SIGKILL)
            self.assertFalse(sigue)

    def test_un_setpriv_que_no_sabe_hacerlo_no_estorba(self):
        """El de Alpine existe, pero no conoce la opción."""
        with tempfile.TemporaryDirectory() as carpeta:
            falso = Path(carpeta) / "setpriv"
            falso.write_text("#!/bin/sh\necho 'unrecognized option' >&2\nexit 1\n")
            falso.chmod(0o755)
            externas._atado.cache_clear()
            self.addCleanup(externas._atado.cache_clear)
            with mock.patch.dict(os.environ, {"PATH": f"{carpeta}:{os.environ['PATH']}"}):
                self.assertEqual(ejecutar(python("print('hola')"), 10, threading.Event()).texto, "hola\n")

    def test_programa_inexistente_no_lanza(self):
        self.assertNotEqual(ejecutar(["no-existe-ojo"], 5, threading.Event()).codigo, 0)


if __name__ == "__main__":
    unittest.main()
