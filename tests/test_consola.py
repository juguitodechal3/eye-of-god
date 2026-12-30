"""La bienvenida de la terminal: el dios que mira, el nombre y los datos del escaneo."""

import colorsys
import io
import os
import re
import unittest
from unittest import mock

from ojodedios import arte, gustos
from ojodedios.consola import Consola
from ojodedios.gustos import Gustos

DATOS = [("Programa", "HTB 10.129.13.43"), ("Permiso", "laboratorio de Hack The Box, por su VPN"), ("Alcance", "10.129.13.43"),
         ("Carpeta", "/home/alguien/una carpeta con un nombre bastante largo/resultados/htb-10-129-13-43/2026-12-29_125545")]


class Terminal(io.StringIO):
    def isatty(self):
        return True


def bienvenida(ancho, salida=None, color=False, colores=""):
    salida = salida or Terminal()
    with mock.patch("shutil.get_terminal_size", return_value=os.terminal_size((ancho, 40))), mock.patch.dict(os.environ, COLORTERM=colores):
        Consola(salida, color=color).portada("9.8.7", DATOS)
    return salida.getvalue()


CORONA, OJO = "78", "a"  # sus tintas
ZEUS = arte.retrato("zeus")


def sitios(tintas, retrato=ZEUS):
    return [(f, c) for f, fila in enumerate(retrato.tintas) for c, tinta in enumerate(fila) if tinta in tintas]


def tonos(linea):
    """De cada letra de una línea coloreada, su tono de 0 a 360, o None si es gris. Códigos de 256 colores."""
    salida = []
    for codigo, texto in re.findall(r"\x1b\[([0-9;]*)m([^\x1b]*)", "\x1b[0m" + linea):
        n = int(codigo.removeprefix("38;5;")) if codigo.startswith("38;5;") else 0
        rgb = [v and 55 + 40 * v for v in ((n - 16) // 36, (n - 16) // 6 % 6, (n - 16) % 6)] if 16 <= n < 232 else [0, 0, 0]
        tono, _, viveza = colorsys.rgb_to_hls(*(v / 255 for v in rgb))
        salida += [round(tono * 360) if viveza > 0.3 else None] * len(texto)
    return salida


class Dibujo(unittest.TestCase):
    def test_es_zeus_con_su_laurel_y_un_solo_ojo_vivo(self):
        corona, ojo, tercio = sitios(CORONA), sitios(OJO), arte.ALTO / 3
        izquierda = sum(c < arte.ANCHO / 2 for _, c in corona)
        self.assertGreater(min(izquierda, len(corona) - izquierda), 20)
        self.assertLess(max(f for f, _ in corona), tercio)
        self.assertGreater(len(ojo), 8)
        self.assertGreater(min(f for f, _ in ojo), tercio)
        self.assertLess(max(c for _, c in ojo), arte.ANCHO / 2)


class Bienvenida(unittest.TestCase):
    def test_en_una_terminal_ancha_los_datos_van_al_lado_del_dibujo(self):
        lineas = bienvenida(140).splitlines()
        fila = next(l for l in lineas if "HTB 10.129.13.43" in l)
        self.assertGreater(fila.index("Programa"), arte.ANCHO)
        self.assertTrue(fila[:arte.ANCHO].strip())

    def test_en_una_estrecha_van_debajo_y_nada_se_sale(self):
        for ancho in (140, 100, 80, 44, 30):
            with self.subTest(ancho):
                salida = bienvenida(ancho)
                self.assertLessEqual(max(map(len, salida.splitlines())), ancho)
                self.assertIn("HTB 10.129.13.43", salida)
        self.assertNotIn("@@", bienvenida(30))

    def test_un_dato_largo_se_parte_pero_se_puede_leer_entero(self):
        for ancho in (140, 60):
            columnas = [re.split(r"\s{2,}", l)[-1] for l in bienvenida(ancho).splitlines()]
            self.assertIn(DATOS[-1][1].replace(" ", ""), "".join(columnas).replace(" ", ""))

    def test_dice_el_nombre_tambien_en_texto(self):
        self.assertIn("Eye of God 9.8.7", bienvenida(140))

    def test_sin_terminal_no_dibuja_ni_colorea(self):
        salida = bienvenida(140, io.StringIO())
        self.assertNotIn("@@", salida)
        self.assertIn("Eye of God 9.8.7", salida)
        self.assertIn("HTB 10.129.13.43", salida)

    def test_en_color_la_corona_es_amarilla_y_el_ojo_cian(self):
        lineas = bienvenida(140, color=True).splitlines()
        limpias = [re.sub(r"\x1b\[[0-9;]*m", "", l)[:arte.ANCHO].ljust(arte.ANCHO) for l in lineas]
        primera = limpias.index(ZEUS.letras[0])
        for tintas, desde, hasta in ((CORONA, 40, 60), (OJO, 165, 190)):
            with self.subTest(tintas):
                vistos = {tonos(lineas[primera + f])[c] for f, c in sitios(tintas)}
                self.assertTrue(all(t is not None and desde <= t <= hasta for t in vistos), vistos)

    def test_sale_el_dios_que_se_haya_elegido_y_con_sus_colores(self):
        kratos = arte.retrato("kratos")
        for elegido, desde, hasta in ((Gustos(dios="kratos"), 0, 15), (Gustos(dios="kratos", colores="poseidon"), 180, 200)):
            with self.subTest(elegido.colores), mock.patch.object(gustos, "cargar", return_value=elegido):
                lineas = bienvenida(140, color=True).splitlines()
                limpias = [re.sub(r"\x1b\[[0-9;]*m", "", l)[:arte.ANCHO].ljust(arte.ANCHO) for l in lineas]
                self.assertEqual(limpias[1:arte.ALTO + 1], list(kratos.letras))
                vistos = {tonos(lineas[1 + f])[c] for f, c in sitios("7", kratos)}
                self.assertTrue(all(t is not None and desde <= t <= hasta for t in vistos), vistos)

    def test_si_la_terminal_puede_los_colores_son_exactos(self):
        with mock.patch.object(gustos, "cargar", return_value=Gustos(dios="kratos")):
            salida = bienvenida(140, color=True, colores="truecolor")
        self.assertIn("\x1b[38;2;240;55;43m", salida)
        self.assertEqual(re.sub(r"\x1b\[[0-9;]*m", "", salida).count("\x1b"), 0)


    def test_en_color_dice_lo_mismo_y_no_deja_la_terminal_tenida(self):
        color = bienvenida(140, color=True)
        self.assertEqual(re.sub(r"\x1b\[[0-9;]*m", "", color), bienvenida(140))
        self.assertTrue(all(l.endswith("\x1b[0m") or "\x1b" not in l or l.rindex("\x1b[0m") > max((m.start() for m in re.finditer(r"\x1b\[(?!0m)", l)), default=-1) for l in color.splitlines()))


if __name__ == "__main__":
    unittest.main()
