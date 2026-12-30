"""Los dioses fuera de la ventana: su retrato fijo, sus palabras y sus colores."""

import importlib.util
import re
import subprocess
import sys
import unittest
from pathlib import Path

from ojodedios import arte
from ojodedios.gustos import AZAR
from ojodedios.panteon import DIOSES

RAIZ = Path(__file__).resolve().parent.parent
SIN_MOTOR = subprocess.run([sys.executable, "-c", "import gi; gi.require_version('JavaScriptCore', '6.0')"], capture_output=True).returncode


def brillo(color):
    """Luminancia relativa de WCAG."""
    canales = [int(color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    r, g, b = (c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in canales)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


class Retratos(unittest.TestCase):
    def test_son_los_mismos_que_se_mueven_en_la_ventana(self):
        esculpidos = re.search(r"NOMBRES: \[([^\]]*)\]", (RAIZ / "ojodedios/programa/web/dioses.js").read_text(encoding="utf-8"))[1]
        self.assertEqual(re.findall(r'"(\w+)"', esculpidos), list(DIOSES))

    def test_cada_letra_tiene_su_color(self):
        for r in map(arte.retrato, (*DIOSES, AZAR)):
            self.assertEqual({len(f) for f in (*r.letras, *r.tintas)}, {arte.ANCHO})
            self.assertEqual((len(r.letras), len(r.tintas)), (arte.ALTO, arte.ALTO))
            self.assertTrue(all((l == " ") == (t == "0") for f, g in zip(r.letras, r.tintas) for l, t in zip(f, g)))
            self.assertLessEqual({t for f in r.tintas for t in f}, set("0123456789abcdef"))

    def test_es_texto_que_cualquier_terminal_sabe_ensenar(self):
        for r in map(arte.retrato, (*DIOSES, AZAR)):
            self.assertTrue(all(f.isascii() and f.isprintable() for f in r.letras))

    def test_cada_uno_tiene_un_solo_ojo_vivo_en_su_lado_de_la_cara(self):
        for r in map(arte.retrato, DIOSES):
            ojo = [(f, c) for f, fila in enumerate(r.tintas) for c, tinta in enumerate(fila) if tinta == "a"]
            juntas = [(f, c) for f, c in ojo if sum(abs(f - g) <= 2 and abs(c - d) <= 7 for g, d in ojo) > 6]
            self.assertGreater(len(juntas), 6)
            self.assertLess(max(c for _, c in juntas), arte.ANCHO / 2 + 2)
            self.assertLess(max(f for f, _ in juntas) - min(f for f, _ in juntas), 6)

    def test_el_de_al_azar_es_una_interrogacion_y_su_punto_un_ojo(self):
        tintas = arte.retrato(AZAR).tintas
        ojo = [f for f, fila in enumerate(tintas) if "a" in fila]
        self.assertGreater(min(ojo), arte.ALTO * 0.6)
        self.assertTrue(any(set(fila) == {"0"} for fila in tintas[arte.ALTO // 2:min(ojo)]), "entre el gancho y el punto hay un hueco")

    def test_ninguno_se_parece_a_otro(self):
        todos = {clave: "".join(arte.retrato(clave).letras) for clave in DIOSES}
        for uno in todos:
            for otro in todos:
                if uno < otro:
                    self.assertGreater(sum(a != b for a, b in zip(todos[uno], todos[otro])), 300, f"{uno} y {otro}")

    @unittest.skipIf(SIN_MOTOR, "hace falta JavaScriptCore")
    def test_estan_hechos_con_el_motor_de_ahora(self):
        """Si se toca una escultura hay que repetir: python3 taller/retratos.py"""
        modulo = importlib.util.spec_from_file_location("retratos", RAIZ / "taller/retratos.py")
        retratos = importlib.util.module_from_spec(modulo)
        modulo.loader.exec_module(retratos)
        self.assertEqual(retratos.todos(), arte.RETRATOS.read_text(encoding="utf-8"))


class Dioses(unittest.TestCase):
    def test_cada_uno_dice_lo_suyo(self):
        for que in ("nombre", "titulo", "lema"):
            dichos = [getattr(d, que) for d in DIOSES.values()]
            self.assertTrue(all(dichos))
            self.assertEqual(len(set(dichos)), len(DIOSES))

    def test_sus_colores_se_leen_sobre_negro(self):
        """Con `oro` va escrito el lema y pintado el botón, con letra negra; con `iris`, los enlaces."""
        for clave, d in DIOSES.items():
            with self.subTest(clave):
                contraste = {nombre: (brillo(color) + 0.05) / 0.05 for nombre, color in d.colores.items()}
                self.assertGreater(contraste["oro"], 4.5)
                self.assertGreater(contraste["iris"], 7)
                self.assertGreater(contraste["fantasma"], 4.5)
                self.assertGreater(contraste["tormenta"], 3)

    def test_se_escriben_como_los_entiende_una_hoja_de_estilos(self):
        for d in DIOSES.values():
            self.assertEqual(list(d.colores), ["oro", "iris", "tormenta", "fantasma"])
            self.assertTrue(all(re.fullmatch(r"#[0-9a-f]{6}", c) for c in d.colores.values()))
            self.assertEqual(d.estilo, f"--oro: {d.oro}; --iris: {d.iris}; --tormenta: {d.tormenta}; --fantasma: {d.fantasma};")

    def test_zeus_lleva_los_colores_del_tema(self):
        tema = (RAIZ / "ojodedios/informe/tema.css").read_text(encoding="utf-8").partition("@media print")[0]
        self.assertEqual({nombre: re.search(rf"--{nombre}: (#\w+)", tema)[1] for nombre in DIOSES["zeus"].colores}, DIOSES["zeus"].colores)


if __name__ == "__main__":
    unittest.main()
