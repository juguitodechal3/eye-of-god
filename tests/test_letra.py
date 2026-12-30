"""Lapidaria, la letra de los titulares: que el fichero sea el que hace su taller y que no le falte ni una letra."""

import importlib.util
import re
import string
import struct
import unittest
import zlib
from pathlib import Path

from ojodedios.panteon import DIOSES

RAIZ = Path(__file__).resolve().parent.parent


def taller():
    modulo = importlib.util.spec_from_file_location("letra", RAIZ / "taller/letra.py")
    letra = importlib.util.module_from_spec(modulo)
    modulo.loader.exec_module(letra)
    return letra


def abrir(woff):
    """Las tablas de un fichero WOFF."""
    firma, _, largo, cuantas = struct.unpack(">4sIIH", woff[:14])
    assert firma == b"wOFF" and largo == len(woff)
    tablas = {}
    for i in range(cuantas):
        nombre, donde, junto, suelto, _ = struct.unpack(">4sIIII", woff[44 + 20 * i:64 + 20 * i])
        datos = woff[donde:donde + junto]
        tablas[nombre.decode()] = datos if junto == suelto else zlib.decompress(datos)
        assert len(tablas[nombre.decode()]) == suelto
    return tablas


class Lapidaria(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.taller = taller()
        cls.fuente = cls.taller.Fuente()

    def test_es_la_que_hace_su_taller(self):
        """Si se toca una letra hay que repetir: python3 taller/letra.py"""
        hay, sale = abrir(self.taller.DESTINO.read_bytes()), self.taller.tablas(self.fuente)
        hay["head"] = hay["head"][:8] + bytes(4) + hay["head"][12:]  # la suma del fichero entero
        self.assertEqual(set(hay), set(sale))
        for nombre in sale:
            self.assertEqual(hay[nombre] == sale[nombre], True, nombre)

    def test_la_suma_del_fichero_cuadra(self):
        """Hay programas que, si no, no la abren."""
        ttf = self.taller.fichero(self.taller.tablas(self.fuente), woff=False)
        self.assertEqual(sum(struct.unpack(f">{len(ttf) // 4}I", ttf)) % 2 ** 32, 0xB1B0AFBA)

    def test_tiene_todo_lo_que_se_titula_con_ella(self):
        html = (RAIZ / "ojodedios/programa/web/index.html").read_text(encoding="utf-8")
        titulos = re.findall(r"<(h1|h2|legend|button)\b[^>]*>(.*?)</\1>", html, re.S)
        self.assertGreater(len(titulos), 20)
        escrito = "".join(re.sub(r"<[^>]*>", "", texto) for _, texto in titulos) + "".join(d.nombre + d.titulo + d.lema for d in DIOSES.values())
        nombres = string.ascii_letters + string.digits + "áéíóúüñçÁÉÍÓÚÜÑÇàèòïâêôãõäöå ·.,:;…-–—_/\\()[]«»“”‘’'\"&@#%+*=€$°¿?¡!"  # los de los escaneos los pone cada cual
        self.assertEqual({c for c in escrito + nombres if c != "\n"} - set(self.fuente.mapa), set())

    def test_ninguna_se_queda_en_blanco(self):
        for signo, dibujo in self.fuente.mapa.items():
            if not signo.isspace():
                with self.subTest(signo):
                    self.assertTrue(dibujo in self.fuente.compuestos or self.fuente.glifos[dibujo])
                    self.assertGreater(self.fuente.avances[dibujo], 100)

    def test_las_letras_de_una_palabra_no_se_tocan(self):
        acercar, letras = self.fuente.acercar(), self.fuente.letras
        for una in string.ascii_letters:
            for otra in string.ascii_lowercase:
                a, b = letras[una], letras[otra]
                separa = a.margenes[1] + b.margenes[0] + acercar.get((self.fuente.numero[una], self.fuente.numero[otra]), 0)
                filas = b.alto // self.taller.PASO + 1
                if (junto := min(separa + x + y for x, y in zip(a.entra[1][:filas], b.entra[0]))) < 40:
                    self.fail(f"{una}{otra}: {junto:.0f}")


if __name__ == "__main__":
    unittest.main()
