import io
import os
import stat
import sys
import unittest
from pathlib import Path
from unittest import mock

from ojodedios import escaneo, hosts
from ojodedios.alcance import Alcance
from ojodedios.modelo import Estado
from tests.laboratorio import carpeta_temporal
from tests.test_cli import ojo


class _TtyEntrada(io.StringIO):
    def isatty(self) -> bool:
        return True


def _sudo_falso(carpeta: Path, codigo: int = 0) -> Path:
    bin_dir = carpeta / "bin"
    bin_dir.mkdir(exist_ok=True)
    script = bin_dir / "sudo"
    if codigo == 0:
        script.write_text('#!/bin/sh\nexec "$@"\n', encoding="utf-8")
    else:
        script.write_text(f"#!/bin/sh\nexit {codigo}\n", encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return bin_dir


class PropuestaHosts(unittest.TestCase):
    def test_una_linea_por_ip_y_varias_webs_del_mismo_nombre(self):
        alcance = Alcance.de_texto("10.129.13.43\n")
        estado = Estado("HTB Cohort")
        estado.virtuales = {"dev.cohort.htb": "10.129.13.43", "cohort.htb": "10.129.13.43", "*.cohort.htb": "10.129.13.43"}
        estado.webs = {
            "http://cohort.htb/": {"host": "cohort.htb"},
            "https://cohort.htb:8443/": {"host": "cohort.htb"},
        }
        p = hosts.propuesta(estado, alcance, "")
        self.assertEqual(p.lineas, ["10.129.13.43 cohort.htb dev.cohort.htb # eyeofgod htb-cohort"])
        self.assertEqual(p.estan, [])
        self.assertEqual(p.viejas, [])
        self.assertEqual(p.chocan, [])
        self.assertEqual(p.rechazados, [])

    def test_nombre_ya_puesto_vieja_nuestra_y_choque_ajeno(self):
        alcance = Alcance.de_texto("10.129.13.0/24\n")
        estado = Estado("Acme")
        estado.virtuales = {
            "ya.htb": "10.129.13.43",
            "movido.htb": "10.129.13.44",
            "sigue.htb": "10.129.13.10",
            "choca.htb": "10.129.13.44",
            "mano.htb": "10.129.13.44",
        }
        actual = "\n".join([
            "10.129.13.43 ya.htb # eyeofgod acme",
            "10.129.13.10 movido.htb sigue.htb # eyeofgod acme",
            "10.0.0.9 choca.htb",
            "10.0.0.8 mano.htb  # eyeofgod acme",
        ]) + "\n"
        p = hosts.propuesta(estado, alcance, actual)
        self.assertEqual(p.estan, ["ya.htb"])
        self.assertEqual(p.viejas, ["10.129.13.10 movido.htb sigue.htb # eyeofgod acme"])
        self.assertIn(("choca.htb", "10.0.0.9"), p.chocan)
        self.assertIn(("mano.htb", "10.0.0.8"), p.chocan)
        self.assertEqual(
            p.lineas,
            [
                "10.129.13.10 sigue.htb # eyeofgod acme",
                "10.129.13.44 movido.htb # eyeofgod acme",
            ],
        )

    def test_manda_la_primera_linea_que_lo_nombra_como_en_el_sistema(self):
        estado = Estado("Acme")
        estado.virtuales = {"a.htb": "10.0.0.5"}
        alcance = Alcance.de_texto("10.0.0.5\n")
        bien_y_mal = hosts.propuesta(estado, alcance, "10.0.0.5 a.htb\n10.0.0.9 a.htb\n")
        self.assertEqual((bien_y_mal.estan, bien_y_mal.chocan, bien_y_mal.lineas), (["a.htb"], [], []))
        mal_y_bien = hosts.propuesta(estado, alcance, "10.0.0.9 a.htb\n10.0.0.5 a.htb # eyeofgod acme\n")
        self.assertEqual((mal_y_bien.estan, mal_y_bien.chocan, mal_y_bien.lineas), ([], [("a.htb", "10.0.0.9")], []))

    def test_la_misma_ip_escrita_de_otra_forma_es_la_misma(self):
        estado = Estado("Acme")
        estado.virtuales = {"a.htb": "fd00::5"}
        self.assertEqual(hosts.propuesta(estado, Alcance.de_texto("fd00::5\n"), "fd00:0:0::0005 a.htb\n").estan, ["a.htb"])

    def test_rechaza_hostiles_y_acepta_dominio_en_alcance(self):
        alcance = Alcance.de_texto("10.0.0.0/24\napp.acme.com\n!vetado.htb\n")
        estado = Estado("Prueba")
        estado.virtuales = {
            "github.com": "10.0.0.5",
            "localhost": "10.0.0.5",
            "a b.htb": "10.0.0.5",
            "x.htb\n1.2.3.4 y.htb": "10.0.0.5",
            "x#y.htb": "10.0.0.5",
            "vetado.htb": "10.0.0.5",
            "fuera.htb": "192.168.1.10",
            "app.acme.com": "10.0.0.5",
        }
        p = hosts.propuesta(estado, alcance, "")
        self.assertEqual(p.lineas, ["10.0.0.5 app.acme.com # eyeofgod prueba"])
        self.assertCountEqual(
            p.rechazados,
            ["github.com", "localhost", "a b.htb", "x.htb\n1.2.3.4 y.htb", "x#y.htb", "vetado.htb", "fuera.htb"],
        )

    def test_sin_salto_final_nuestras_y_orden_quitar_con_ajena(self):
        ruta = carpeta_temporal(self) / "hosts"
        with mock.patch.object(hosts, "HOSTS", ruta):
            args, entrada = hosts.orden_anadir(["10.0.0.5 a.htb # eyeofgod uno"], "127.0.0.1 localhost")
            self.assertEqual(args, ["sudo", "tee", "-a", str(ruta)])
            self.assertEqual(entrada, "\n10.0.0.5 a.htb # eyeofgod uno\n")
            texto = "\n".join([
                "127.0.0.1 localhost",
                "10.0.0.5 a.htb # eyeofgod uno",
                "10.0.0.6 b.htb # eyeofgod dos",
                "10.0.0.7 c.htb  # eyeofgod uno",
            ])
            self.assertEqual(hosts.nuestras(texto, "Uno"), ["10.0.0.5 a.htb # eyeofgod uno"])
            with self.assertRaises(ValueError):
                hosts.orden_quitar(["10.0.0.7 c.htb  # eyeofgod uno"])
            with self.assertRaises(ValueError):
                hosts.orden_quitar(["10.0.0.9 ajena.htb"])


class OrdenHosts(unittest.TestCase):
    def setUp(self):
        self.tmp = carpeta_temporal(self)
        self.hosts_path = self.tmp / "hosts"
        self.hosts_path.write_text("127.0.0.1 localhost\n10.0.0.9 otro.htb # eyeofgod otro\n10.0.0.8 mano.htb  # eyeofgod mi-app\n", encoding="utf-8")
        self.enterContext(mock.patch.object(hosts, "HOSTS", self.hosts_path))
        self.enterContext(mock.patch.dict(os.environ))
        alcance_txt = "10.0.0.0/24\n"
        alcance = Alcance.de_texto(alcance_txt)
        estado, carpeta = escaneo.crear(alcance, escaneo.Opciones(), "Mi App", self.tmp / "res")
        estado.virtuales = {
            "portal.htb": "10.0.0.5",
            "github.com": "10.0.0.5",
            "x.htb\n1.2.3.4 y.htb": "10.0.0.5",
        }
        estado.guardar(carpeta / "estado.json")
        self.carpeta = carpeta

    def test_ver_y_sin_terminal_no_tocan_fichero(self):
        antes = self.hosts_path.read_text(encoding="utf-8")
        codigo, salida, _ = ojo("hosts", self.carpeta, "--ver")
        self.assertEqual(codigo, 0)
        self.assertIn("10.0.0.5 portal.htb # eyeofgod mi-app", salida)
        self.assertIn("sudo tee -a", salida)
        self.assertIn("No me fío de:", salida)
        self.assertNotIn("\n1.2.3.4 y.htb", salida)
        self.assertEqual(self.hosts_path.read_text(encoding="utf-8"), antes)

        with mock.patch.object(sys, "stdin", io.StringIO("s\n")):
            codigo2, salida2, _ = ojo("hosts", self.carpeta)
        self.assertEqual(codigo2, 0)
        self.assertIn("sudo tee -a", salida2)
        self.assertEqual(self.hosts_path.read_text(encoding="utf-8"), antes)

    def test_contestando_n_y_s_y_quitar(self):
        bin_dir = _sudo_falso(self.tmp)
        os.environ["PATH"] = f"{bin_dir}:{os.environ.get('PATH', '')}"

        with mock.patch.object(sys, "stdin", _TtyEntrada("n\n")):
            codigo, salida, _ = ojo("hosts", self.carpeta)
        self.assertEqual(codigo, 0)
        self.assertIn("No se ha tocado nada", salida)
        self.assertNotIn("portal.htb", self.hosts_path.read_text(encoding="utf-8"))

        with mock.patch.object(sys, "stdin", _TtyEntrada("s\n")):
            codigo, salida, _ = ojo("hosts", self.carpeta)
        self.assertEqual(codigo, 0, salida)
        despues = self.hosts_path.read_text(encoding="utf-8")
        self.assertIn("10.0.0.5 portal.htb # eyeofgod mi-app\n", despues)

        with mock.patch.object(sys, "stdin", _TtyEntrada("s\n")):
            codigo, salida, _ = ojo("hosts", self.carpeta, "--quitar")
        self.assertEqual(codigo, 0, salida)
        final = self.hosts_path.read_text(encoding="utf-8")
        self.assertNotIn("portal.htb", final)
        self.assertIn("127.0.0.1 localhost", final)
        self.assertIn("10.0.0.9 otro.htb # eyeofgod otro", final)
        self.assertIn("10.0.0.8 mano.htb  # eyeofgod mi-app", final)

    def test_sudo_que_falla(self):
        bin_dir = _sudo_falso(self.tmp, codigo=1)
        os.environ["PATH"] = f"{bin_dir}:{os.environ.get('PATH', '')}"
        with mock.patch.object(sys, "stdin", _TtyEntrada("s\n")):
            codigo, salida, _ = ojo("hosts", self.carpeta)
        self.assertEqual(codigo, 1)
        self.assertIn("falló con código 1", salida)


if __name__ == "__main__":
    unittest.main()
