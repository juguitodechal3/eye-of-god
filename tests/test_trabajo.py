"""El escaneo que lleva la ventana: qué cuenta mientras trabaja y cómo se empieza, se para y se sigue."""

import json
import threading
import time
import unittest
from unittest import mock

from ojodedios import escaneo, marcas
from ojodedios.escaneo import ErrorUso
from ojodedios.modelo import Estado, Hallazgo
from ojodedios.motor import Fase, Omitida, ejecutar_fases
from ojodedios.programa.pedido import leer
from ojodedios.programa.seguimiento import Seguimiento
from ojodedios.programa.trabajo import Trabajo, anuncio
from tests.laboratorio import carpeta_temporal
from tests.objetivo import Objetivo, contexto

PEDIDO = {"objetivo": "127.0.0.1", "permiso": "mio", "modo": "normal", "nombre": "Mi máquina"}


def fallo(n, severidad="alta", host="127.0.0.1"):
    return Hallazgo("t", f"Fallo {n}", severidad, "confirmada", host, url=f"http://{host}/{n}")


class Anuncio(unittest.TestCase):
    """El aviso del escritorio cuando un escaneo acaba y nadie está mirando la ventana."""

    def decir(self, animo, resumen="", aviso="", **severidades):
        return anuncio({"programa": "Acme", "animo": animo, "resumen": resumen, "aviso": aviso, "severidades": dict.fromkeys(("critica", "alta", "media", "baja", "info"), 0) | severidades})

    def test_dice_lo_que_ha_salido_sin_contar_lo_informativo(self):
        self.assertEqual(self.decir("fin", critica=2, alta=1, info=9), ("Acme: escaneo terminado", "2 críticas y 1 alta."))

    def test_sin_fallos_o_sin_nadie_lo_explica(self):
        self.assertEqual(self.decir("fin", aviso="No se detectó ningún fallo.", info=9), ("Acme: escaneo terminado", "No se detectó ningún fallo."))
        self.assertEqual(self.decir("fin", info=9), ("Acme: escaneo terminado", "Solo hay hallazgos informativos."))
        self.assertEqual(self.decir("nadie", aviso="No contesta."), ("Acme: no contesta nadie", "No contesta."))

    def test_un_error_no_parece_un_final(self):
        self.assertEqual(self.decir("error", resumen="El escaneo se paró por un error: disco lleno.", alta=1), ("Acme: el escaneo se ha parado", "El escaneo se paró por un error: disco lleno."))


class Seguir(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.o = Objetivo()
        cls.addClassCleanup(cls.o.cerrar)

    def recorrer(self, *fases, **estado):
        """Pasa las fases por el motor de verdad y devuelve quien las ha seguido."""
        ctx = contexto(self, self.o)
        for clave, valor in estado.items():
            setattr(ctx.estado, clave, valor)
        ctx.consola = s = Seguimiento(ctx.estado, list(fases))
        ejecutar_fases(ctx, list(fases))
        return s

    def test_desde_el_principio_se_sabe_que_fases_hay(self):
        s = Seguimiento(Estado("x"), [Fase("a", "Primera", None), Fase("b", "Segunda", None)])
        self.assertEqual([(f["titulo"], f["estado"]) for f in s.ver()["fases"]], [("Primera", "espera"), ("Segunda", "espera")])
        self.assertEqual((s.ver()["trafico"], s.ver()["encontrado"]), ("", ""))  # «0 peticiones» no dice nada

    def test_cada_fase_dice_por_donde_va_y_como_acabo(self):
        vistas = []

        def lenta(ctx):
            ctx.consola.avance("puertos", 3, 10, "faltan 2 min")
            vistas.append(ctx.consola.ver()["fases"])
            return "3 puertos"

        def quieta(ctx):
            vistas.append(ctx.consola.ver()["fases"])
            raise Omitida("falta nuclei")
        s = self.recorrer(Fase("a", "Puertos", lenta), Fase("b", "Nuclei", quieta), Fase("c", "Rota", lambda _: 1 / 0))
        self.assertEqual((vistas[0][0]["estado"], vistas[0][0]["avance"], vistas[0][1]["estado"]), ("curso", {"titulo": "puertos", "hechos": 3, "total": 10, "detalle": "faltan 2 min"}, "espera"))
        self.assertIsNone(vistas[1][1]["avance"])  # el de la fase anterior no se queda
        fases = s.ver()["fases"]
        self.assertEqual([(f["estado"], f["resumen"]) for f in fases], [("hecha", "3 puertos"), ("omitida", "falta nuclei"), ("error", "falló: division by zero")])
        self.assertEqual([f["avance"] for f in fases], [None] * 3)
        self.assertEqual(fases[0]["duracion"], "menos de 1 s")

    def test_los_hallazgos_se_dan_una_sola_vez_y_en_su_sitio(self):
        s = self.recorrer(Fase("a", "A", lambda c: c.hallazgo(fallo(1)) or "ok"), Fase("b", "B", lambda c: [c.hallazgo(fallo(2)), c.hallazgo(fallo(3, "info")), c.hallazgo(fallo(2))] and "ok"))
        todo = s.ver()
        self.assertEqual([(h["titulo"], h["severidad"], h["donde"]) for h in todo["hallazgos"]], [("Fallo 1", "alta", "http://127.0.0.1/1"), ("Fallo 2", "alta", "http://127.0.0.1/2")])
        self.assertEqual(todo["severidades"], {"critica": 0, "alta": 2, "media": 0, "baja": 0, "info": 1})
        self.assertLess(todo["hallazgos"][0]["lugar"], 0.5)
        self.assertGreaterEqual(todo["hallazgos"][1]["lugar"], 0.5)
        self.assertEqual([h["titulo"] for h in s.ver(desde=1)["hallazgos"]], ["Fallo 2"])
        self.assertEqual((s.ver(desde=99)["hallazgos"], s.ver(desde=99)["total"]), ([], 2))

    def test_al_seguir_un_escaneo_ensena_lo_que_ya_se_sabia(self):
        s = self.recorrer(Fase("a", "A", None), Fase("b", "B", lambda _: "ok"), fases={"a": {"titulo": "A", "estado": "hecha", "resumen": "listo", "segundos": 61, "notas": []}},
                          hallazgos={"1": fallo(1)}, peticiones=40)
        v = s.ver()
        self.assertEqual([(f["estado"], f["resumen"], f["duracion"]) for f in v["fases"]], [("hecha", "listo", "1 min"), ("hecha", "ok", "menos de 1 s")])
        self.assertEqual([h["titulo"] for h in v["hallazgos"]], ["Fallo 1"])
        self.assertGreaterEqual(v["segundos"], 61)
        self.assertEqual(v["trafico"], "40 peticiones")

    def test_cuenta_las_peticiones_y_ensena_las_ultimas(self):
        s = Seguimiento(Estado("x"), [])
        for n in range(200):
            s.peticion("GET", f"http://a.test/{n}\x1b[2J{'x' * 500}", 200)
        v = s.ver()
        self.assertEqual(v["trafico"], "200 peticiones")
        self.assertTrue(v["ultimas"][-1].startswith("GET a.test/199"))
        self.assertTrue(v["ultimas"][-1].endswith(" 200"))
        self.assertLess(len(v["ultimas"]), 50)
        self.assertLess(max(map(len, v["ultimas"])), 130)
        self.assertNotIn("\x1b", json.dumps(v["ultimas"], ensure_ascii=False))

    def test_cuenta_lo_encontrado_y_dice_por_donde_empezar(self):
        def web(ctx):
            ctx.estado.subdominios["a.test"] = {"ips": ["127.0.0.1"], "cname": [], "fuentes": [], "comodin": False}
            ctx.estado.subdominios["b.test"] = {"ips": [], "cname": [], "fuentes": [], "comodin": False}
            ctx.estado.ips["127.0.0.1"] = {"nombres": ["a.test"], "puertos": {"22": {"servicio": "ssh"}, "80": {"servicio": "http"}}}
            ctx.estado.webs["http://a.test"] = {"host": "a.test", "ip": "127.0.0.1", "puerto": 80, "estado": 200, "titulo": "Inicio", "tecnologias": {"nginx": "1.2", "PHP": ""}, "cdn": [], "cortafuegos": [], "redirige": "", "favicon": None, "inicio": "http://a.test/"}
            ctx.hallazgo(fallo(1, "critica", "a.test"))
            return "ok"
        v = self.recorrer(Fase("web", "Web", web), fases={"dns": {"estado": "hecha"}}).ver()
        self.assertEqual(v["encontrado"], "1 nombre, 2 puertos abiertos y 1 sitio web")
        ficha, = v["hosts"]
        self.assertEqual((ficha["host"], ficha["ip"], ficha["severidad"], ficha["fallos"], ficha["tecnologias"], ficha["puertos"]), ("a.test", "127.0.0.1", "critica", "Fallo 1.", "nginx 1.2, PHP", "Puertos: 22 ssh, 80 http"))

    def test_se_puede_mirar_mientras_varios_hilos_escriben(self):
        estado, parar, errores = Estado("x"), threading.Event(), []
        s = Seguimiento(estado, [Fase("a", "A", None)])
        s.fase(1, 1, "A")

        def escribir(quien):
            n = 0
            while not parar.is_set():
                n += 1
                s.peticion("GET", f"http://a.test/{quien}/{n}", 200)
                h = fallo(f"{quien}-{n}")
                estado.agregar(h)
                s.hallazgo(h)
                estado.subdominios[f"{quien}-{n}.test"] = {"ips": ["1.1.1.1"]}
                estado.ips[f"{quien}-{n}"] = {"puertos": {"80": {}}}
        hilos = [threading.Thread(target=escribir, args=(q,)) for q in range(3)]
        for h in hilos:
            h.start()
        try:
            for _ in range(200):
                json.dumps(s.ver(desde=10**9))
        except Exception as e:  # noqa: BLE001
            errores.append(e)
        finally:
            parar.set()
            for h in hilos:
                h.join()
        self.assertEqual(errores, [])


class ConTrabajo(unittest.TestCase):
    """Fases de mentira: `ocupada` no acaba hasta que se abre `puerta` o se para el escaneo."""

    def setUp(self):
        self.raiz = carpeta_temporal(self) / "resultados"
        self.puerta = threading.Event()
        self.dentro = threading.Event()

        def ocupada(ctx):
            self.dentro.set()
            for _ in ctx.paralelo(lambda _: self.puerta.wait(10), [1]):
                pass
            ctx.hallazgo(fallo(1))
            return "ok"
        self.fases = [Fase("dns", "Nombres", lambda c: "un nombre"), Fase("web", "Sitios", ocupada)]
        parche = mock.patch.object(escaneo, "FASES", self.fases)
        parche.start()
        self.addCleanup(parche.stop)
        self.t = Trabajo(self.raiz)
        self.addCleanup(self.cerrar)

    def cerrar(self):
        self.puerta.set()
        self.t.parar()
        self.assertTrue(self.t.esperar(5))

    def empezar(self, **cambios):
        return self.t.escanear(leer(PEDIDO | cambios))

    def acabar(self):
        self.puerta.set()
        self.assertTrue(self.t.esperar(5))
        return self.t.avance()


class Marcha(ConTrabajo):
    def test_un_escaneo_entero(self):
        self.assertIsNone(self.t.avance())
        i = self.empezar()
        self.assertTrue(self.dentro.wait(5))
        v = self.t.avance()
        self.assertEqual((v["id"], v["programa"], v["que"], v["animo"]), (i, "Mi máquina", "Escaneo normal de 127.0.0.1, a 10 peticiones por segundo como mucho.", "trabajo"))
        v = self.acabar()
        self.assertEqual((v["animo"], [f["estado"] for f in v["fases"]], v["total"]), ("fin", ["hecha", "hecha"], 1))
        self.assertIn("Escaneo normal", v["resumen"])
        self.assertTrue((self.raiz / i / "informe.html").is_file())
        self.assertEqual((self.raiz / i / "alcance.txt").read_text(), "@programa: Mi máquina\n@autorizacion: es mío\n127.0.0.1\n")

    def test_el_que_acaba_de_empezar_ya_tiene_sitio(self):
        with mock.patch.object(escaneo, "recorrer", side_effect=lambda *a, **k: time.sleep(0.2) or RECORRER(*a, **k)):
            i = self.empezar()
            self.assertEqual(self.t.carpeta(i), self.raiz / i)  # aún no hay nada escrito
        with self.assertRaises(ErrorUso):
            self.t.carpeta("mi-maquina/2020-01-01_000000")

    def test_solo_uno_a_la_vez(self):
        self.empezar()
        with self.assertRaisesRegex(ErrorUso, "en marcha"):
            self.empezar()
        self.acabar()
        self.assertTrue(self.empezar())

    def test_parar_guarda_lo_hecho_y_se_puede_seguir(self):
        i = self.empezar()
        self.assertTrue(self.dentro.wait(5))
        inicio = time.monotonic()
        self.t.parar()
        self.assertTrue(self.t.esperar(5))
        self.assertLess(time.monotonic() - inicio, 2)
        v = self.t.avance()
        self.assertEqual((v["animo"], [f["estado"] for f in v["fases"]]), ("parado", ["hecha", "interrumpida"]))
        self.assertTrue(v["aviso"].startswith("Se quedó a medias, en la fase 2 de 2."), v["aviso"])
        self.assertEqual(self.t.seguir(i), i)
        self.assertEqual(self.acabar()["animo"], "fin")
        self.assertEqual(len(list(self.raiz.glob("*/*"))), 1)

    def test_parar_nada_mas_empezar_tambien_vale(self):
        with mock.patch.object(escaneo, "recorrer", side_effect=lambda *a, **k: time.sleep(0.2) or RECORRER(*a, **k)):
            self.empezar()
            self.t.parar()
            self.assertTrue(self.t.esperar(5))
        self.assertEqual(self.t.avance()["animo"], "parado")
        self.assertIn("en la fase 1 de 2", self.t.avance()["aviso"])
        self.assertFalse(self.dentro.is_set())

    def test_un_error_se_ensena_y_no_deja_la_ventana_atascada(self):
        with mock.patch.object(escaneo.informe, "escribir", side_effect=OSError(28, "No queda espacio en el dispositivo")):
            self.empezar()
            v = self.acabar()
        self.assertEqual(v["animo"], "error")
        self.assertIn("No queda espacio", v["resumen"])
        self.assertTrue(self.empezar())

    def test_si_no_contesta_nadie_se_dice(self):
        self.fases[1] = Fase("web", "Sitios", lambda c: "0 sitios")
        self.empezar()
        v = self.acabar()
        self.assertEqual(v["animo"], "nadie")
        self.assertIn("encendido", v["aviso"])

    def test_avisa_al_terminar_a_quien_lo_pida(self):
        avisos = []
        self.t.al_terminar = avisos.append
        self.empezar()
        self.acabar()
        self.assertEqual([a["animo"] for a in avisos], ["fin"])

    def test_un_pasivo_dice_que_no_toca_el_objetivo(self):
        self.puerta.set()
        self.fases[:] = [Fase("pasivo", "Fuentes", lambda c: "ok", activa=False)]
        self.empezar(objetivo="acme.example", modo="pasivo", permiso="")
        self.assertEqual(self.acabar()["que"], "Escaneo pasivo de acme.example. No le envía nada: solo pregunta a fuentes públicas.")


class Cola(ConTrabajo):
    """Varios escaneos, uno detrás de otro."""

    def poner(self, nombre, **cambios):
        return self.t.encolar(leer(PEDIDO | {"nombre": nombre} | cambios))

    def nombres(self):
        return [e["programa"] for e in self.t.avance()["cola"]]

    def hechos(self):
        return sorted(e["programa"] for e in self.t.anteriores())

    def hasta(self, condicion):
        limite = time.monotonic() + 5
        while not condicion():
            self.assertLess(time.monotonic(), limite, "no llega")
            time.sleep(0.01)

    def test_sin_nada_en_marcha_empieza_ya(self):
        i = self.poner("Uno")
        self.assertEqual(self.t.avance()["id"], i)
        self.assertEqual(self.nombres(), [])

    def test_con_uno_en_marcha_espera_y_dice_que_es(self):
        self.poner("Uno")
        self.assertEqual(self.poner("Dos", modo="profundo"), "")
        self.poner("Tres")
        v = self.t.avance()
        self.assertEqual([(e["programa"], e["que"]) for e in v["cola"]], [("Dos", "Escaneo profundo de 127.0.0.1"), ("Tres", "Escaneo normal de 127.0.0.1")])
        self.assertFalse(v["cola_quieta"])

    def test_al_acabar_uno_empieza_el_siguiente(self):
        avisos = []
        self.t.al_terminar = lambda final: avisos.append((final["programa"], final["animo"]))
        for nombre in ("Uno", "Dos", "Tres"):
            self.poner(nombre)
        self.puerta.set()
        self.hasta(lambda: len(avisos) == 3)
        self.assertEqual(avisos, [("Uno", "fin"), ("Dos", "fin"), ("Tres", "fin")])
        self.assertEqual(self.hechos(), ["Dos", "Tres", "Uno"])

    def test_los_que_ya_han_acabado_siguen_a_la_vista(self):
        """Al acabar uno empieza el siguiente en el acto: sin esto, quien mira no se entera de cómo fue."""
        vistos = lambda: [(e["programa"], e["resumen"]) for e in self.t.avance()["acabados"]]
        uno = self.poner("Uno")
        self.poner("Dos")
        self.poner("Tres")
        self.assertEqual(vistos(), [])
        self.t.parar()
        self.assertTrue(self.t.esperar(5))
        self.t.seguir_cola()
        self.assertEqual([e["id"] for e in self.t.avance()["acabados"]], [uno])
        self.assertRegex(vistos()[0][1], "a medias")
        self.puerta.set()
        self.hasta(lambda: self.hechos() == ["Dos", "Tres", "Uno"] and not self.t.ocupado)
        self.assertEqual([nombre for nombre, _ in vistos()], ["Uno", "Dos"])  # el último ya se ve entero
        self.assertNotIn("a medias", vistos()[1][1])
        self.poner("Cuatro")
        self.assertEqual(vistos(), [])  # es otra tanda

    def test_se_puede_quitar_uno(self):
        for nombre in ("Uno", "Dos", "Tres"):
            self.poner(nombre)
        dos = self.t.avance()["cola"][0]["numero"]
        self.t.quitar(dos)
        self.assertEqual(self.nombres(), ["Tres"])
        for malo in (dos, 99, None, "x", True):
            with self.subTest(malo), self.assertRaisesRegex(ErrorUso, "cola"):
                self.t.quitar(malo)

    def test_parar_para_solo_ese_y_los_demas_esperan(self):
        self.poner("Uno")
        self.poner("Dos")
        self.assertTrue(self.dentro.wait(5))
        self.t.parar()
        self.assertTrue(self.t.esperar(5))
        v = self.t.avance()
        self.assertEqual((v["programa"], v["animo"], self.nombres(), v["cola_quieta"]), ("Uno", "parado", ["Dos"], True))
        self.dentro.clear()
        self.t.seguir_cola()
        self.assertTrue(self.dentro.wait(5))
        self.assertEqual((self.t.avance()["programa"], self.nombres()), ("Dos", []))

    def test_con_la_cola_quieta_lo_nuevo_se_pone_detras(self):
        self.poner("Uno")
        self.poner("Dos")
        self.t.parar()
        self.assertTrue(self.t.esperar(5))
        self.assertEqual(self.poner("Tres"), "")
        self.assertEqual(self.nombres(), ["Dos", "Tres"])

    def test_no_se_puede_seguir_una_cola_vacia_ni_a_la_vez_que_otro(self):
        with self.assertRaises(ErrorUso):
            self.t.seguir_cola()
        self.poner("Uno")
        self.poner("Dos")
        with self.assertRaisesRegex(ErrorUso, "en marcha"):
            self.t.seguir_cola()
        self.assertEqual(self.nombres(), ["Dos"])

    def test_si_uno_se_rompe_va_el_siguiente(self):
        bien, veces = escaneo.recorrer, []

        def a_la_primera_no(*a, **k):
            veces.append(1)
            if len(veces) == 1:
                raise OSError(5, "Error de entrada/salida")
            return bien(*a, **k)
        self.puerta.set()
        avisos = []
        self.t.al_terminar = lambda final: avisos.append(final["animo"])
        with mock.patch.object(escaneo, "recorrer", a_la_primera_no):
            parado = threading.Event()
            with mock.patch.object(self.t, "_correr", side_effect=lambda *a, f=self.t._correr: parado.wait(5) and f(*a)):
                self.poner("Uno")
                self.poner("Dos")
            parado.set()
            self.hasta(lambda: len(avisos) == 2)
        self.assertEqual(avisos, ["error", "fin"])

    def test_si_no_se_puede_ni_empezar_la_cola_espera_y_lo_dice(self):
        self.poner("Uno")
        self.poner("Dos")
        with mock.patch.object(escaneo, "crear", side_effect=OSError(28, "No queda espacio en el dispositivo")):
            self.puerta.set()
            self.hasta(lambda: not self.t.en_marcha)
            self.hasta(lambda: self.t.avance()["cola_quieta"])
        v = self.t.avance()
        self.assertEqual((self.nombres(), v["animo"]), (["Dos"], "fin"))
        self.assertIn("No queda espacio", v["cola_aviso"])
        self.t.seguir_cola()
        self.assertEqual((self.nombres(), self.t.avance()["cola_aviso"]), ([], ""))

    def test_al_cerrar_los_que_esperan_quedan_como_sin_terminar(self):
        self.poner("Uno")
        self.poner("Dos", modo="profundo", ritmo="7")
        self.poner("Tres", cuentas=[{"sitio": "http://127.0.0.1", "usuario": "ana", "clave": "de-prueba"}])
        self.t.parar()
        self.assertTrue(self.t.esperar(5))
        self.t.guardar_cola()
        self.assertEqual(self.nombres(), [])
        self.assertEqual({e["programa"]: e["terminado"] for e in self.t.anteriores()}, {"Uno": False, "Dos": False, "Tres": False})
        dos = next(e["id"] for e in self.t.anteriores() if e["programa"] == "Dos")
        self.assertEqual(Estado.cargar(self.raiz / dos / "estado.json").opciones["ritmo"], 7)
        self.assertEqual([f.name for f in self.raiz.rglob("*") if f.is_file() and b"de-prueba" in f.read_bytes()], [])
        self.puerta.set()
        self.t.seguir(dos)
        self.assertTrue(self.t.esperar(5))
        self.assertEqual(self.t.avance()["animo"], "fin")

    def test_cerrar_justo_al_acabar_no_empieza_otro(self):
        """`parar` y el final de un escaneo pueden cruzarse."""
        for _ in range(20):
            self.poner("Uno")
            self.poner("Dos")
            self.puerta.set()
            self.t.parar()
            self.hasta(lambda: not self.t.en_marcha)
            time.sleep(0.005)
            self.assertFalse(self.t.en_marcha)
            self.t.guardar_cola()
            self.puerta.clear()


class Cuentas(ConTrabajo):
    CUENTA = {"sitio": "http://127.0.0.1/entrar", "usuario": "ana", "clave": "de-prueba"}

    def setUp(self):
        super().setUp()
        self.vistas = []
        self.fases[0] = Fase("dns", "Nombres", lambda c: self.vistas.append([x.usuario for x in c.cuentas]) or "un nombre")

    def test_llegan_al_escaneo_y_no_al_disco(self):
        self.empezar(cuentas=[self.CUENTA])
        self.acabar()
        self.assertEqual(self.vistas, [["ana"]])
        self.assertEqual([f.name for f in self.raiz.rglob("*") if f.is_file() and b"de-prueba" in f.read_bytes()], [])
        self.assertNotIn("de-prueba", json.dumps(self.t.avance()))

    def test_mientras_no_se_cierre_el_programa_seguir_y_repetir_las_recuerdan(self):
        i = self.empezar(cuentas=[self.CUENTA])
        self.t.parar()
        self.assertTrue(self.t.esperar(5))
        self.vistas.clear()
        self.t.seguir(i)
        self.acabar()
        self.t.repetir(i)
        self.acabar()
        self.assertEqual([v for v in self.vistas if v], self.vistas)
        self.assertGreaterEqual(len(self.vistas), 1)
        otro = Trabajo(self.raiz)
        otro.repetir(i)
        self.assertTrue(otro.esperar(5))
        self.assertEqual(self.vistas[-1], [])


class Anteriores(ConTrabajo):
    def test_salen_del_mas_nuevo_al_mas_viejo_con_lo_que_encontraron(self):
        self.puerta.set()
        for nombre in ("Uno", "Dos"):
            self.empezar(nombre=nombre)
            self.acabar()
        (self.raiz / "uno" / "2020-01-01_000000").mkdir()
        (self.raiz / "uno" / "2020-01-01_000000" / "estado.json").write_text("{]")
        (self.raiz / "suelto.txt").write_text("nada")
        dos, uno = self.t.anteriores()
        self.assertEqual((dos["programa"], uno["programa"]), ("Dos", "Uno"))
        self.assertEqual((uno["terminado"], uno["severidades"], uno["objetivo"]), (True, {"critica": 0, "alta": 1, "media": 0, "baja": 0, "info": 0}, "127.0.0.1"))
        self.assertRegex(uno["cuando"], r"^\d+ de \w+ de \d{4}, \d\d:\d\d$")
        self.assertEqual(len(self.t.anteriores(maximo=1)), 1)

    def test_lo_que_marcaste_como_falso_no_se_cuenta(self):
        self.puerta.set()
        i = self.empezar()
        self.acabar()
        self.assertEqual(self.t.anteriores()[0]["severidades"]["alta"], 1)
        marcas.poner(self.raiz / i, fallo(1).id, "falso")
        self.assertEqual(self.t.anteriores()[0]["severidades"]["alta"], 0)
        marcas.poner(self.raiz / i, fallo(1).id)
        self.assertEqual(self.t.anteriores()[0]["severidades"]["alta"], 1)

    def test_el_que_esta_en_marcha_no_es_uno_anterior(self):
        self.empezar()
        self.assertTrue(self.dentro.wait(5))
        self.assertEqual(self.t.anteriores(), [])

    def test_sin_carpeta_de_resultados_no_hay_ninguno(self):
        self.assertEqual(self.t.anteriores(), [])

    def test_repetir_usa_el_mismo_alcance_y_las_mismas_opciones(self):
        self.puerta.set()
        i = self.empezar(modo="profundo", ritmo="7", evitar="127.0.0.1/salir")
        self.acabar()
        otro = self.t.repetir(i)
        self.acabar()
        self.assertNotEqual(i, otro)
        a, b = (Estado.cargar(self.raiz / x / "estado.json") for x in (i, otro))
        self.assertEqual((a.programa, a.opciones), (b.programa, b.opciones))
        self.assertEqual((self.raiz / i / "alcance.txt").read_text(), (self.raiz / otro / "alcance.txt").read_text())
        self.assertEqual(b.anterior, a.inicio)

    def test_el_informe_se_hace_con_el_aspecto_de_hoy(self):
        self.puerta.set()
        i = self.empezar()
        self.acabar()
        (self.raiz / i / "informe.html").write_text("viejo")
        self.assertIn("Mi máquina: informe de Eye of God", self.t.informe(i))

    def test_solo_se_sale_de_la_carpeta_de_resultados_quien_tenga_permiso(self):
        fuera = self.raiz.parent / "secreto" / "2026-01-01_000000"
        fuera.mkdir(parents=True)
        (fuera / "estado.json").write_text("{}")
        (self.raiz / "x").mkdir(parents=True)
        for malo in ("../secreto/2026-01-01_000000", "x/../../secreto/2026-01-01_000000", str(fuera), "", ".", "..", "x", "x/2026-01-01_000000", "x\0/2026-01-01_000000", "x/2026-01-01_000000\n", None, 7):
            with self.subTest(malo):
                for orden in (self.t.carpeta, self.t.informe, self.t.seguir, self.t.repetir):
                    with self.assertRaises(ErrorUso):
                        orden(malo)


RECORRER = escaneo.recorrer

if __name__ == "__main__":
    unittest.main()
