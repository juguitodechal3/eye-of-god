"""El panel que va junto al informe: repasar los fallos, ver qué ha cambiado, apuntar nombres y vigilar. Y traer un programa."""

import json
import os
import threading
import unittest
from unittest import mock

from ojodedios import hosts, marcas, programas
from ojodedios.alcance import Alcance
from ojodedios.escaneo import ErrorUso
from ojodedios.modelo import Estado
from ojodedios.programa import panel
from tests import test_despues, test_vigilar
from tests.laboratorio import carpeta_temporal
from tests.test_despues import fallo, hecho


class Repasar(test_despues.ConCarpeta):
    def setUp(self):
        super().setUp()
        self.uno, self.dos, self.nota = fallo(), fallo("env-expuesto", "/.env", "", "critica"), fallo("cabecera", "/", "", "info")
        self.carpeta = self.guardar(hecho(self.uno, self.dos, self.nota))

    def test_salen_del_mas_grave_al_menos_con_lo_que_se_apunto(self):
        marcas.poner(self.carpeta, self.uno.id, "reportado", "enviado el lunes")
        lista = panel.fallos(self.carpeta)["fallos"]
        self.assertEqual([(f["id"], f["severidad"], f["estado"], f["nota"]) for f in lista],
                         [(self.dos.id, "critica", "", ""), (self.uno.id, "alta", "reportado", "enviado el lunes"), (self.nota.id, "info", "", "")])
        self.assertEqual((lista[0]["corto"], lista[0]["titulo"], lista[0]["donde"], lista[0]["confianza"]), (self.dos.corto, self.dos.titulo, self.dos.url, "Confirmado"))

    def test_si_son_muchos_dice_cuantos_faltan(self):
        with mock.patch.object(panel, "CABEN", 2):
            v = panel.fallos(self.carpeta)
        self.assertEqual((len(v["fallos"]), v["faltan"]), (2, 1))
        self.assertEqual(panel.fallos(self.carpeta)["faltan"], 0)

    def test_marcar_se_guarda_y_rehace_el_informe(self):
        v = panel.marcar(self.carpeta, self.dos.id, "falso", "es de ejemplo")
        self.assertEqual((v["id"], v["estado"], v["nota"]), (self.dos.id, "falso", "es de ejemplo"))
        self.assertEqual(marcas.leer(self.carpeta)[self.dos.id].estado, "falso")
        self.assertIn("Descartados por ti", (self.carpeta / "informe.html").read_text(encoding="utf-8"))
        self.assertEqual(panel.marcar(self.carpeta, self.dos.id, "", "")["estado"], "")
        self.assertEqual(marcas.leer(self.carpeta), {})

    def test_lo_que_no_vale_no_se_guarda(self):
        for fallo_, estado, nota in (("no-existe", "falso", ""), (None, "falso", ""), (self.dos.id, "raro", ""), (self.dos.id, 7, ""), (self.dos.id, "falso", ["x"]), ([], "", "")):
            with self.subTest(fallo=fallo_, estado=estado, nota=nota), self.assertRaises(ErrorUso):
                panel.marcar(self.carpeta, fallo_, estado, nota)
        self.assertEqual(marcas.leer(self.carpeta), {})

    def test_marcar_dos_a_la_vez_no_pierde_ninguno(self):
        varios = [fallo(ruta=f"/x{n}?id=1") for n in range(12)]
        carpeta = self.guardar(hecho(*varios), "2026-12-05_100000")
        hilos = [threading.Thread(target=panel.marcar, args=(carpeta, h.id, "reportado", "")) for h in varios]
        for h in hilos:
            h.start()
        for h in hilos:
            h.join()
        self.assertEqual(len(marcas.leer(carpeta)), 12)

    def test_el_reporte_sale_en_los_dos_idiomas(self):
        self.assertIn("Cómo repetirlo", panel.reporte(self.carpeta, self.uno.id)["texto"])
        self.assertIn("Steps to reproduce", panel.reporte(self.carpeta, self.uno.id, ingles=True)["texto"])
        with self.assertRaises(ErrorUso):
            panel.reporte(self.carpeta, "nada")


class Comparar(test_despues.ConCarpeta):
    def setUp(self):
        super().setUp()
        self.a, self.b, self.c = fallo(), fallo(ruta="/y?id=1"), fallo("env-expuesto", "/.env", "", "critica", fase="web")
        self.vieja = self.guardar(hecho(self.a, self.b), "2026-12-01_100000")
        self.nueva = self.guardar(hecho(self.a, self.c, inicio="2026-12-08T10:00:00+01:00"), "2026-12-08_100000")

    def test_con_el_anterior_si_no_se_dice_otro(self):
        v = panel.comparar(self.nueva)
        self.assertEqual({g["titulo"]: [f["id"] for f in g["fallos"]] for g in v["grupos"]}, {"Nuevo": [self.c.id], "Ya no está": [self.b.id]})
        self.assertEqual((v["siguen"], v["con"]), ("Sigue 1 fallo de antes.", "acme/2026-12-01_100000"))
        self.assertIn("1 de diciembre de 2026", v["entre"])
        self.assertEqual([(o["id"], o["cuando"]) for o in v["otros"]], [("acme/2026-12-01_100000", "1 de diciembre de 2026, 10:00")])

    def test_con_otro_y_en_cualquier_orden(self):
        self.assertEqual(panel.comparar(self.vieja, self.nueva)["grupos"], panel.comparar(self.nueva, self.vieja)["grupos"])

    def test_dos_del_mismo_segundo_van_en_el_orden_de_sus_carpetas(self):
        """La fecha va por segundos: con ella sola, lo nuevo podía salir como si fuera lo de antes."""
        iguales = [self.guardar(hecho(*fallos), f"2026-12-10_100000{fin}") for fallos, fin in (((self.a,), ""), ((self.a, self.c), "-2"))]
        for este, otro in (iguales, iguales[::-1]):
            self.assertEqual({g["titulo"]: [f["id"] for f in g["fallos"]] for g in panel.comparar(este, otro)["grupos"]}, {"Nuevo": [self.c.id]})

    def test_si_es_el_primero_lo_dice(self):
        v = panel.comparar(self.vieja)
        self.assertEqual((v["grupos"], v["con"]), ([], ""))
        self.assertIn("más viejo", v["entre"])
        self.assertEqual([o["id"] for o in v["otros"]], ["acme/2026-12-08_100000"])

    def test_solo_con_los_del_mismo_programa(self):
        ajena = self.guardar(hecho(self.a), "2026-12-02_100000")
        otra = self.programa.parent / "otro"
        otra.mkdir()
        ajena = ajena.rename(otra / ajena.name)
        with self.assertRaisesRegex(ErrorUso, "mismo programa"):
            panel.comparar(self.nueva, ajena)

    def test_las_listas_largas_se_cortan_y_se_dice(self):
        e = hecho(self.a, inicio="2026-12-09T10:00:00+01:00")
        e.subdominios |= {f"n{i:02}.acme.com": {"fuentes": [], "ips": ["203.0.113.7"], "cname": [], "comodin": False} for i in range(30)}
        v = panel.comparar(self.guardar(e, "2026-12-09_100000"), self.nueva)
        nombres, = [x for x in v["listas"] if x["titulo"] == "Nombres nuevos"]
        self.assertEqual((len(nombres["cosas"]), nombres["mas"]), (panel.COSAS, 30 - panel.COSAS))

    def test_todo_igual(self):
        v = panel.comparar(self.guardar(hecho(self.a, self.c, inicio="2026-12-09T10:00:00+01:00"), "2026-12-09_100000"))
        self.assertEqual((v["grupos"], v["listas"], v["siguen"]), ([], [], "Siguen 2 fallos de antes. Lo demás está igual."))


class Nombres(unittest.TestCase):
    def setUp(self):
        self.tmp = carpeta_temporal(self)
        self.fichero = self.tmp / "hosts"
        self.fichero.write_text("127.0.0.1 localhost\n10.0.0.9 otro.htb # eyeofgod otro\n", encoding="utf-8")
        self.enterContext(mock.patch.object(hosts, "HOSTS", self.fichero))
        bin_ = self.tmp / "bin"
        bin_.mkdir()
        self.pkexec = bin_ / "pkexec"
        self.permitir(True)
        self.enterContext(mock.patch.dict(os.environ, {"PATH": f"{bin_}:{os.environ['PATH']}"}))
        self.carpeta = self.tmp / "resultados/mi-app/2026-12-01_100000"
        self.carpeta.mkdir(parents=True)
        (self.carpeta / "alcance.txt").write_text("@autorizacion: sí\n10.0.0.0/24\n")
        e = Estado("Mi App")
        e.virtuales = {"portal.htb": "10.0.0.5", "dev.portal.htb": "10.0.0.5"}
        e.guardar(self.carpeta / "estado.json")

    def permitir(self, si):
        self.pkexec.write_text('#!/bin/sh\nexec "$@"\n' if si else "#!/bin/sh\nexit 126\n")
        self.pkexec.chmod(0o755)

    def test_dice_que_falta_y_como_hacerlo_a_mano(self):
        v = panel.nombres(self.carpeta)
        self.assertEqual((v["faltan"], v["puestas"], v["fichero"]), (["10.0.0.5 dev.portal.htb portal.htb"], [], str(self.fichero)))
        self.assertEqual(v["nombres"], ["portal.htb", "dev.portal.htb"])
        self.assertEqual(v["ordenes"], [f"echo '10.0.0.5 dev.portal.htb portal.htb # eyeofgod mi-app' | sudo tee -a {self.fichero}"])

    def test_los_apunta_y_los_quita_sin_tocar_lo_ajeno(self):
        antes = self.fichero.read_text()
        v = panel.apuntar(self.carpeta)
        self.assertEqual((v["faltan"], v["puestas"]), ([], ["10.0.0.5 dev.portal.htb portal.htb"]))
        self.assertEqual(self.fichero.read_text(), antes + "10.0.0.5 dev.portal.htb portal.htb # eyeofgod mi-app\n")
        self.assertEqual(panel.apuntar(self.carpeta)["puestas"], v["puestas"])  # otra vez no hace nada
        self.assertEqual(panel.borrar_nombres(self.carpeta)["puestas"], [])
        self.assertEqual(self.fichero.read_text(), antes)

    def test_si_no_se_pone_la_clave_se_dice_y_no_cambia_nada(self):
        antes = self.fichero.read_text()
        self.permitir(False)
        with self.assertRaisesRegex(ErrorUso, "no lo autorizó"):
            panel.apuntar(self.carpeta)
        self.assertEqual(self.fichero.read_text(), antes)

    def test_los_que_ya_apuntan_a_otro_sitio_se_cuentan(self):
        self.fichero.write_text("10.0.0.99 portal.htb\n")
        v = panel.nombres(self.carpeta)
        self.assertEqual((v["chocan"], v["faltan"]), ([{"nombre": "portal.htb", "ip": "10.0.0.99"}], ["10.0.0.5 dev.portal.htb"]))


class Vigilar(test_vigilar.Base):
    def setUp(self):
        super().setUp()
        self.raiz = self.casa / "resultados"
        self.carpeta = self.raiz / "acme/2026-12-01_100000"
        self.carpeta.mkdir(parents=True)

    def hacer(self, alcance="@autorizacion: es mío\nacme.test\n", **opciones):
        (self.carpeta / "alcance.txt").write_text(alcance)
        Estado("Acmé S.A.", opciones={"modo": "normal", "ritmo": 10, **opciones}).guardar(self.carpeta / "estado.json")

    def test_enciende_con_una_copia_del_alcance_que_no_se_mueve(self):
        self.hacer(ritmo=2.5)
        self.assertIsNone(panel.vigilado(self.carpeta)["ahora"])
        v = panel.vigilar(self.carpeta, "1d", self.raiz)
        self.assertEqual((v["ahora"]["cada"], v["ahora"]["cuando"], v["ahora"]["proximo"]), ("1d", "cada día", "2026-12-30 18:00"))
        copia = Alcance.leer(self.raiz / "acme/vigilar.txt")
        self.assertEqual((copia.programa, copia.autorizacion, copia.ritmo, [r.texto for r in copia.incluye]), ("Acmé S.A.", "es mío", 2.5, ["acme.test"]))
        self.assertIn("systemctl --user enable --now eyeofgod-acme-s-a.timer", self.dichas)
        self.assertEqual((self.raiz / "acme/vigilar.txt").stat().st_mode & 0o777, 0o600)

    def test_lo_que_ya_dice_el_alcance_no_se_cambia(self):
        texto = "@programa: Otro nombre\n@autorizacion: es mío\n@ritmo: 3\nacme.test\n"
        self.hacer(texto)
        panel.vigilar(self.carpeta, "7d", self.raiz)
        self.assertEqual((self.raiz / "acme/vigilar.txt").read_text(), texto)

    def test_se_cambia_y_se_deja(self):
        self.hacer()
        panel.vigilar(self.carpeta, "1d", self.raiz)
        self.assertEqual(panel.vigilar(self.carpeta, "6h", self.raiz)["ahora"]["cuando"], "cada 6 horas")
        self.assertIsNone(panel.vigilar(self.carpeta, "", self.raiz)["ahora"])
        self.assertEqual(list(self.unidades.iterdir()), [])
        self.assertFalse((self.raiz / "acme/vigilar.txt").exists())

    def test_sin_permiso_escrito_no_se_vigila(self):
        self.hacer("acme.test\n", modo="pasivo")
        self.assertIn("permiso", panel.vigilado(self.carpeta)["impide"])
        with self.assertRaisesRegex(ErrorUso, "permiso"):
            panel.vigilar(self.carpeta, "1d", self.raiz)
        self.assertFalse((self.raiz / "acme/vigilar.txt").exists())

    def test_cada_cuanto_tiene_que_ser_uno_de_los_suyos(self):
        self.hacer()
        for malo in ("5m", None, 7, "1d; rm"):
            with self.subTest(malo), self.assertRaises(ErrorUso):
                panel.vigilar(self.carpeta, malo, self.raiz)
        self.assertEqual(list(panel.vigilado(self.carpeta)["cada"])[:2], ["1h", "2h"])


class Traer(unittest.TestCase):
    def con(self, texto, **datos):
        p = programas.Programa("Acme", "https://hackerone.com/acme", texto, **{"dentro": 2, "fuera": 1} | datos)
        with mock.patch.object(programas, "traer", return_value=p) as pedido:
            v = panel.traer("https://hackerone.com/acme")
        pedido.assert_called_once_with("https://hackerone.com/acme")
        return v

    def test_lo_convierte_en_lo_que_se_escribe_en_la_ventana(self):
        v = self.con("@programa: Acme\n@autorizacion: x\n@ritmo: 5\nacme.com     # la web\n*.acme.com\n\n!pagos.acme.com\n", avisos=["Pide una cabecera."])
        self.assertEqual((v["nombre"], v["objetivo"], v["evitar"], v["ritmo"], v["avisos"], v["por_leer"]), ("Acme", "acme.com *.acme.com", "pagos.acme.com", "5", ["Pide una cabecera."], []))
        self.assertEqual(v["resumen"], "Acme: 2 dentro y 1 fuera.")

    def test_lo_que_hay_que_leer_se_da_aparte(self):
        self.assertEqual(self.con("# @autorizacion: x\nacme.com\n", por_leer=["Todo lo de pagos"])["por_leer"], ["Todo lo de pagos"])

    def test_uno_cerrado_no_se_trae(self):
        with self.assertRaisesRegex(ErrorUso, "cerrado"):
            self.con("# @autorizacion: x\nacme.com\n", abierto=False)

    def test_solo_admite_texto(self):
        for malo in (None, 7, ["x"], "x" * 5000):
            with self.subTest(malo if malo is None else type(malo)), self.assertRaises(ErrorUso):
                panel.traer(malo)


if __name__ == "__main__":
    unittest.main()
