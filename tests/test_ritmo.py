import threading
import unittest

from ojodedios.ritmo import Cancelado, Ritmo


class Turnos(unittest.TestCase):
    def setUp(self):
        self.ahora = 1000.0
        self.r = Ritmo(por_clave=10, total=100, reloj=lambda: self.ahora)

    def test_espacia_las_peticiones_al_mismo_host(self):
        self.assertAlmostEqual(self.r.turno("a"), 0.0)
        self.assertAlmostEqual(self.r.turno("a"), 0.1)
        self.assertAlmostEqual(self.r.turno("a"), 0.2)

    def test_hosts_distintos_solo_comparten_el_limite_global(self):
        self.r.turno("a")
        self.assertAlmostEqual(self.r.turno("b"), 0.01)

    def test_el_tiempo_ocioso_no_acumula_rafagas(self):
        self.r.turno("a")
        self.ahora += 60
        self.assertAlmostEqual(self.r.turno("a"), 0.0)
        self.assertAlmostEqual(self.r.turno("a"), 0.1)

    def test_frenar_pausa_ese_host_y_reduce_su_ritmo_a_la_mitad(self):
        self.r.frenar("a", 5)
        self.assertAlmostEqual(self.r.turno("a"), 5.0)
        self.assertAlmostEqual(self.r.turno("a"), 5.2)

    def test_frenar_un_host_no_detiene_a_los_demas(self):
        self.r.frenar("a", 30)
        self.r.turno("a")
        self.assertLess(self.r.turno("b"), 0.1)

    def test_cancelar_interrumpe_la_espera(self):
        cancelado = threading.Event()
        cancelado.set()
        r = Ritmo(por_clave=0.01, cancelado=cancelado)
        with self.assertRaises(Cancelado):
            r.esperar("a")


if __name__ == "__main__":
    unittest.main()
