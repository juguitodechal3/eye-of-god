"""La orden entera contra la empresa ficticia. Cada escenario es una clase para que corran a la vez."""

import re
import signal
import subprocess
import sys
import time
import unittest

from ojodedios.modelo import Estado
from tests.objetivo import CLAVE_STRIPE, Objetivo
from tests.test_cli import RAIZ, Base, ojo


class Escaneo(Base):
    def setUp(self):
        super().setUp()
        self.o = Objetivo()
        self.addCleanup(self.o.cerrar)
        self.comunes = ["--salida", self.salida, "--resolvers", self.o.dns.direccion, "--ritmo", "2000"]
        # Si las pruebas corren en segundo plano, la terminal les hace ignorar Ctrl+C, y el programa lo heredaría.
        self.addCleanup(signal.signal, signal.SIGINT, signal.signal(signal.SIGINT, signal.default_int_handler))

    def orden(self, *argumentos):
        return [str(a) for a in (sys.executable, RAIZ / "eyeofgod", *argumentos)]


class Completo(Escaneo):
    def test_de_principio_a_fin(self):
        codigo, salida, errores = ojo("escanear", self.alcance(self.o.alcance), *self.comunes, "--sin", "pasivo,cves", "--sin-externas")
        self.assertEqual((codigo, errores), (0, ""))
        carpeta = self.escaneos()[0]
        estado = Estado.cargar(carpeta / "estado.json")
        self.assertTrue(estado.fin)
        self.assertNotIn("no terminó", (carpeta / "informe.html").read_text())
        self.assertIn("Fichero .env público", (carpeta / "informe.md").read_text())
        self.assertEqual([p.name for p in carpeta.iterdir() if p.stat().st_mode & 0o077], [])
        with self.subTest("la terminal resume lo importante"):
            for dato in ("críticas", "dev.ojo.test", str(carpeta / "informe.html"), str(carpeta / "secretos.jsonl")):
                self.assertIn(dato, salida)
        with self.subTest("ningún secreto completo sale por pantalla ni en el informe"):
            for texto in (salida, *(p.read_text(errors="replace") for p in carpeta.rglob("*") if p.is_file() and p.name != "secretos.jsonl")):
                self.assertNotIn(CLAVE_STRIPE, texto)


class Comparacion(Escaneo):
    def test_el_siguiente_escaneo_marca_lo_nuevo(self):
        rapidas = [*self.comunes, "--solo", "web"]
        ojo("escanear", self.alcance(self.o.alcance + "\n!dev.ojo.test"), *rapidas)
        with self.subTest("ni otro programa, ni uno que miró menos, sirven para comparar"):
            ojo("escanear", self.alcance(self.o.alcance), *self.comunes, "--solo", "dns")
            ojo("escanear", self.alcance(self.o.alcance.replace("Laboratorio", "Ajeno")), *rapidas)
        _, salida, _ = ojo("escanear", self.alcance(self.o.alcance), *rapidas)
        primero, *_, ultimo = [Estado.cargar(c / "estado.json") for c in sorted(self.salida.glob("laboratorio/*"))]
        self.assertEqual(ultimo.anterior, primero.inicio)
        self.assertEqual(sorted(n for n, d in ultimo.subdominios.items() if d["nuevo"]), ["dev.ojo.test"])
        self.assertIn("1 nombre nuevo", salida)


class Interrupcion(Escaneo):
    def test_interrumpir_para_enseguida_y_continuar_llega_al_mismo_sitio(self):
        proceso = subprocess.Popen(self.orden("escanear", self.alcance(self.o.alcance), *self.comunes, "--sin", "pasivo,cves", "--sin-externas"),
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.addCleanup(proceso.kill)
        while not any(p.ruta == "/.git/HEAD" for p in self.o.peticiones):  # ya está en «contenido»
            self.assertIsNone(proceso.poll())
            time.sleep(0.02)
        carpeta = self.escaneos()[0]
        with self.subTest("nadie puede continuarlo mientras sigue en marcha"):
            codigo, _, errores = ojo("continuar", carpeta)
            self.assertEqual(codigo, 2)
            self.assertIn("en marcha", errores)
        inicio = time.monotonic()
        proceso.send_signal(signal.SIGINT)
        salida, _ = proceso.communicate(timeout=20)
        self.assertLess(time.monotonic() - inicio, 3)
        self.assertEqual(proceso.returncode, 130, salida)
        self.assertNotIn("Traceback", salida)
        orden = re.search(r"Para seguir:\s+(.+)", salida)[1]
        self.assertIn("no terminó", (carpeta / "informe.html").read_text())
        parcial = Estado.cargar(carpeta / "estado.json")
        self.assertEqual((parcial.fin, parcial.fases["contenido"]["estado"], parcial.fases["web"]["estado"]), ("", "interrumpida", "hecha"))

        dns_antes = len(self.o.dns.consultas)
        pegada = subprocess.run(orden, shell=True, capture_output=True, text=True, timeout=60)
        self.assertEqual((pegada.returncode, pegada.stderr), (0, ""), orden)
        self.assertNotIn("Nombres y DNS", pegada.stdout)
        self.assertLess(len(self.o.dns.consultas) - dns_antes, 100)
        final = Estado.cargar(carpeta / "estado.json")
        self.assertTrue(final.fin)
        self.assertEqual({f["estado"] for f in final.fases.values()}, {"hecha", "omitida"})
        self.assertLessEqual({"Fichero .env público", "Posible inyección SQL", "Posible toma de control de subdominio"}, {h.titulo for h in final.hallazgos.values()})
        self.assertEqual(len({(r["url"], r["estado"]) for r in final.rutas}), len(final.rutas))


class Terminal(Escaneo):
    def test_cerrar_la_terminal_tambien_guarda_lo_hecho(self):
        for senal in (signal.SIGHUP, signal.SIGTERM):
            with self.subTest(senal.name):
                antes, vistas = set(self.escaneos()), len(self.o.peticiones)
                proceso = subprocess.Popen(self.orden("escanear", self.alcance(self.o.alcance), *self.comunes, "--solo", "vulns", "--sin-externas"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                self.addCleanup(proceso.kill)
                while len(self.o.peticiones) == vistas:
                    self.assertIsNone(proceso.poll())
                    time.sleep(0.02)
                proceso.send_signal(senal)
                self.assertEqual(proceso.wait(20), 130)
                carpeta, = set(self.escaneos()) - antes
                self.assertIn("no terminó", (carpeta / "informe.html").read_text())


class Entrada(Escaneo):
    def test_funciona_desde_cualquier_carpeta_y_a_traves_de_un_enlace(self):
        for nombre in ("eyeofgod", "ojo"):  # «ojo» es el nombre corto
            enlace = self.carpeta / nombre
            enlace.symlink_to(RAIZ / nombre)
            r = subprocess.run([enlace, "--version"], cwd=self.carpeta, capture_output=True, text=True)
            self.assertRegex(r.stdout, "Eye of God")
        r = subprocess.run([sys.executable, "-m", "ojodedios", "--version"], cwd=RAIZ, capture_output=True, text=True)
        self.assertRegex(r.stdout, "Eye of God")


if __name__ == "__main__":
    unittest.main()
