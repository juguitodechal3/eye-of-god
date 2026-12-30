"""La sesión de quien prueba: adónde va y cómo se esconde al contarlo."""

import unittest

from ojodedios.modelo import orden_curl, para_abrir, pasos
from ojodedios.sesion import LA_TUYA, Sesion


class ParaRepetir(unittest.TestCase):
    """Lo que se ve con una cuenta se repite con una cuenta, en todos los pasos y sin enseñar la de quien probó."""
    URL = "https://a.acme.com/x"

    def setUp(self):
        self.sesion = Sesion.pegada("A", self.URL, "sid=8f2c9a7b6d5e4f3a")

    def test_todas_las_ordenes_llevan_la_sesion(self):
        uno, dos = orden_curl(self.URL + "?a='; curl b"), orden_curl(self.URL)
        texto = self.sesion.para_repetir(f"{uno}; {dos}", self.URL)
        self.assertEqual(texto, "; ".join(o.replace("curl ", f"curl -H 'Cookie: sid={LA_TUYA}' ", 1) for o in (uno, dos)))
        self.assertNotIn("8f2c9a7b6d5e4f3a", texto)

    def test_en_el_navegador_se_dice_que_hay_que_haber_entrado(self):
        [paso] = pasos(self.sesion.para_repetir(para_abrir(self.URL), self.URL))
        self.assertEqual(paso, ("abre-dentro", self.URL, ""))

    def test_en_otro_sitio_no_pinta_nada(self):
        for como in (orden_curl("https://b.acme.com/"), para_abrir("https://b.acme.com/")):
            self.assertEqual(self.sesion.para_repetir(como, "https://b.acme.com/"), como)


if __name__ == "__main__":
    unittest.main()
