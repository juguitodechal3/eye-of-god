import contextlib
import io
import itertools
import json
import threading
import time
import unittest
from unittest import mock

from ojodedios.consola import Consola
from ojodedios.fases import FASES
from ojodedios.modelo import Estado, Hallazgo
from ojodedios.motor import Fase, FaseNecesaria, Omitida, Opciones, ejecutar_fases, elegir
from ojodedios.ritmo import Cancelado
from tests.laboratorio import ServidorHTTP
from tests.objetivo import Objetivo, contexto


class ConObjetivo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.o = Objetivo()

    @classmethod
    def tearDownClass(cls):
        cls.o.cerrar()


class Catalogo(unittest.TestCase):
    def test_orden_y_que_solo_la_pasiva_no_toca_al_objetivo(self):
        self.assertEqual([f.clave for f in FASES], ["pasivo", "dns", "puertos", "servicios", "web", "rastreo", "navegador", "contenido", "puertas", "escondidos", "vulns", "ciegas", "llamadas", "cuentas", "cves", "paquetes", "nuclei", "tocar"])
        self.assertEqual([f.clave for f in FASES if not f.activa], ["pasivo"])


class Fases(ConObjetivo):
    def test_un_fallo_en_una_fase_no_detiene_las_siguientes_y_queda_escrito(self):
        ctx = contexto(self, self.o)

        def explota(_):
            raise RuntimeError("averia rara")
        ejecutar_fases(ctx, [Fase("a", "A", explota), Fase("b", "B", lambda c: "bien")])
        self.assertEqual(ctx.estado.fases["a"]["estado"], "error")
        self.assertEqual(ctx.estado.fases["b"]["resumen"], "bien")
        self.assertIn("averia rara", (ctx.carpeta / "registro.log").read_text())
        self.assertTrue(any("A" in n and "averia rara" in n for n in ctx.estado.notas))

    def test_una_fase_omitida_no_figura_como_hecha_y_se_reintenta_al_reanudar(self):
        ctx = contexto(self, self.o)

        def omite(_):
            raise Omitida("falta el programa")
        ejecutar_fases(ctx, [Fase("a", "A", omite), Fase("b", "B", lambda c: "bien")])
        self.assertEqual({k: (f["estado"], f["resumen"]) for k, f in ctx.estado.fases.items()}, {"a": ("omitida", "falta el programa"), "b": ("hecha", "bien")})
        self.assertEqual(ctx.estado.notas, [])
        ejecutar_fases(ctx, [Fase("a", "A", lambda c: "ahora sí")])
        self.assertEqual(ctx.estado.fases["a"]["estado"], "hecha")

    def test_al_repetir_una_fase_se_olvidan_las_notas_de_su_intento_anterior(self):
        ctx = contexto(self, self.o)

        def a_medias(c):
            c.nota("nuclei no está instalado")
            raise Omitida("falta")
        ejecutar_fases(ctx, [Fase("a", "A", lambda c: c.nota("de otra fase") or "ok"), Fase("b", "B", a_medias)])
        ctx.estado = Estado.cargar(ctx.carpeta / "estado.json")
        ejecutar_fases(ctx, [Fase("a", "A", lambda c: "ok"), Fase("b", "B", lambda c: "ok")])
        self.assertEqual(ctx.estado.notas, ["de otra fase"])

    def test_reanudar_no_repite_las_fases_hechas(self):
        ctx = contexto(self, self.o)
        veces = []
        fases = [Fase("a", "A", lambda c: veces.append("a") or "ok"), Fase("b", "B", lambda c: veces.append("b") or "ok")]
        ejecutar_fases(ctx, fases[:1])
        ctx.estado = Estado.cargar(ctx.carpeta / "estado.json")
        ejecutar_fases(ctx, fases)
        self.assertEqual(veces, ["a", "b"])

    def test_interrumpir_guarda_lo_hecho_y_deja_la_fase_pendiente(self):
        ctx = contexto(self, self.o)

        def larga(c):
            c.estado.subdominios["x.ojo.test"] = {}
            raise KeyboardInterrupt
        with self.assertRaises(Cancelado):
            ejecutar_fases(ctx, [Fase("a", "A", larga), Fase("b", "B", lambda c: "ok")])
        guardado = json.loads((ctx.carpeta / "estado.json").read_text())
        self.assertEqual(guardado["fases"]["a"]["estado"], "interrumpida")
        self.assertIn("x.ojo.test", guardado["subdominios"])
        self.assertNotIn("b", guardado["fases"])

    def test_en_modo_pasivo_solo_corren_fases_pasivas(self):
        ctx = contexto(self, self.o, modo="pasivo")
        ejecutar_fases(ctx, [Fase("a", "A", lambda c: "ok", activa=False), Fase("b", "B", lambda c: "ok")])
        self.assertEqual(list(ctx.estado.fases), ["a"])

    def test_solo_y_sin_eligen_fases(self):
        fases = [Fase(x, x, lambda c: "ok") for x in "abc"]
        ctx = contexto(self, self.o, solo=["a", "b"], sin=["b"])
        ejecutar_fases(ctx, fases)
        self.assertEqual(list(ctx.estado.fases), ["a"])


class Eleccion(unittest.TestCase):
    def claves(self, **opciones):
        return [f.clave for f in elegir(FASES, Opciones(**opciones))]

    def test_pedir_una_fase_trae_las_que_le_dan_los_datos(self):
        self.assertEqual(self.claves(solo=["vulns"]), ["dns", "web", "rastreo", "vulns"])
        self.assertEqual(self.claves(solo=["dns"]), ["dns"])

    def test_no_deja_quitar_una_fase_de_la_que_depende_otra(self):
        with self.assertRaisesRegex(FaseNecesaria, "(?:vulns|puertas|escondidos|ciegas|llamadas|cuentas|navegador|tocar).*rastreo"):
            self.claves(sin=["rastreo"])
        self.assertNotIn("rastreo", self.claves(sin=["rastreo", "navegador", "puertas", "escondidos", "vulns", "ciegas", "llamadas", "cuentas", "paquetes", "tocar"]))

    def test_el_modo_pasivo_gana_a_lo_demas(self):
        self.assertEqual(self.claves(modo="pasivo"), ["pasivo"])
        self.assertEqual(self.claves(modo="pasivo", solo=["vulns"]), [])


class Paralelo(ConObjetivo):
    def test_devuelve_cada_elemento_con_su_resultado(self):
        ctx = contexto(self, self.o)
        self.assertEqual(dict(ctx.paralelo(lambda x: x * 2, range(50))), {x: x * 2 for x in range(50)})

    def test_dice_por_donde_va_desde_que_empieza(self):
        ctx = contexto(self, self.o)
        with mock.patch.object(ctx.consola, "avance") as avance:
            list(ctx.paralelo(lambda x: x, "ab", titulo="puertos"))
            list(ctx.paralelo(lambda x: x, "ab"))  # sin título no hay nada que decir
        self.assertEqual([c.args for c in avance.call_args_list], [("puertos", 0, 2), ("puertos", 1, 2), ("puertos", 2, 2)])

    def test_si_cada_elemento_lleva_muchas_peticiones_cuenta_peticiones(self):
        """Con un solo sitio, un minuto entero de «0 de 1» parece un cuelgue."""
        ctx = contexto(self, self.o)

        def seis(_):
            for _ in range(6):
                ctx.pedir(self.o.url("api", "/x"))
                time.sleep(0.1)
        with mock.patch.object(ctx.consola, "avance") as avance:
            list(ctx.paralelo(seis, "a", titulo="rutas", pasos=10))
        cuentas = [c.args for c in avance.call_args_list]
        self.assertEqual((cuentas[0], cuentas[-1]), (("rutas", 0, 10), ("rutas", 10, 10)))
        self.assertTrue(any(0 < van < 10 for _, van, _ in cuentas), cuentas)

    def test_una_excepcion_se_registra_y_no_pierde_el_resto(self):
        ctx = contexto(self, self.o)

        def funcion(x):
            if x == 3:
                raise ValueError("tres")
            return x
        self.assertEqual(len(dict(ctx.paralelo(funcion, range(10)))), 9)
        self.assertIn("tres", (ctx.carpeta / "registro.log").read_text())

    def test_cancelar_no_espera_a_los_pendientes(self):
        ctx = contexto(self, self.o, hilos=2)
        threading.Timer(0.1, ctx.cancelado.set).start()
        inicio = time.monotonic()
        with self.assertRaises(Cancelado):
            for _ in ctx.paralelo(lambda x: ctx.cancelado.wait(5), range(100)):
                pass
        self.assertLess(time.monotonic() - inicio, 2)


class Registro(ConObjetivo):
    def test_cada_peticion_queda_anotada_con_su_cabecera_de_programa(self):
        ctx = contexto(self, self.o)
        ctx.pedir(self.o.url("api", "/x"))
        self.assertIn(f"GET\t{self.o.url('api', '/x')}\t200", (ctx.carpeta / "peticiones.log").read_text())
        self.assertEqual(self.o.peticiones[-1].cabeceras["X-Bug-Bounty"], "prueba")

    def test_cuenta_tambien_las_peticiones_sin_respuesta(self):
        ctx = contexto(self, self.o, "127.0.0.1")
        self.assertIsNone(ctx.pedir("http://127.0.0.1:1/"))
        ctx.guardar()
        self.assertEqual((ctx.estado.peticiones, len((ctx.carpeta / "peticiones.log").read_text().splitlines())), (1, 1))

    def test_deja_constancia_de_las_herramientas_cuyo_trafico_no_puede_contar(self):
        ctx = contexto(self, self.o)
        self.assertEqual([ctx.externa(["true"], 5).codigo for _ in range(2)], [0, 0])
        self.assertEqual(ctx.estado.externas, ["true"])

    def test_pedir_devuelve_none_y_cuenta_el_fallo(self):
        ctx = contexto(self, self.o)
        self.assertIsNone(ctx.pedir("http://blog.ojo.test/"))
        self.assertEqual(ctx.fallos["blog.ojo.test"], {"fuera de alcance": 1})

    def test_cada_peticion_se_cuenta_tambien_a_quien_mira(self):
        ctx = contexto(self, self.o)
        with mock.patch.object(ctx.consola, "peticion") as peticion:
            ctx.pedir(self.o.url("api", "/x"))
        self.assertEqual([c.args for c in peticion.call_args_list], [("GET", self.o.url("api", "/x"), 200)])

    def test_se_puede_guardar_mientras_otros_hilos_siguen_encontrando(self):
        """Al parar siempre queda alguno trabajando, y perder el estado sería perder el escaneo."""
        ctx = contexto(self, self.o)
        parar = threading.Event()

        def encontrar():
            for n in itertools.count():
                if parar.is_set():
                    return
                ctx.hallazgo(Hallazgo("t", f"fallo {n}", "alta", "probable", f"h{n}.test"))
                ctx.nota(f"nota {n}")
        hilos = [threading.Thread(target=encontrar) for _ in range(3)]
        for h in hilos:
            h.start()
        try:
            for _ in range(60):
                ctx.guardar()
        finally:
            parar.set()
            for h in hilos:
                h.join()


class Pantalla(unittest.TestCase):
    def test_el_avance_lleva_su_cuenta_y_su_detalle(self):
        class Terminal(io.StringIO):
            def isatty(self):
                return True
        for argumentos, esperado in ((("puertos", 3, 10), "  puertos 3/10"), (("acme.com: crtsh",), "  acme.com: crtsh"),
                                     (("plantillas de nuclei", 4000, 10000, "faltan unos 10 min"), "  plantillas de nuclei 4000/10000, faltan unos 10 min")):
            with self.subTest(esperado):
                salida = Terminal()
                Consola(salida, color=False).avance(*argumentos)
                self.assertEqual(salida.getvalue().removeprefix("\r\x1b[K"), esperado)

    def test_lo_informativo_va_al_informe_y_no_llena_la_pantalla(self):
        salida = io.StringIO()
        for severidad in ("info", "baja"):
            Consola(salida).hallazgo(Hallazgo("t", f"uno de {severidad}", severidad, "confirmada", "a"))
        self.assertNotIn("uno de info", salida.getvalue())
        self.assertIn("uno de baja", salida.getvalue())

    def test_si_la_terminal_desaparece_el_escaneo_sigue(self):
        class Rota(io.StringIO):
            def write(self, _):
                raise BrokenPipeError
        consola = Consola(Rota())
        consola.linea("hola")
        consola.aviso("sigue")

    def test_no_deja_pasar_secuencias_de_terminal_del_objetivo(self):
        salida = io.StringIO()
        Consola(salida).hallazgo(Hallazgo("t", "T\x1b[2J", "alta", "probable", "a", url="http://a/\x1b]0;x\x07"))
        self.assertNotIn("\x1b", salida.getvalue())


class Cierre(ConObjetivo):
    """Al interrumpir, lo que estaba en vuelo termina cuando lo demás ya se ha cerrado."""

    def test_la_peticion_que_estaba_en_vuelo_tambien_se_apunta(self):
        llega, sigue = threading.Event(), threading.Event()

        def lento(_):
            llega.set()
            sigue.wait(10)
            return 200, [], b""
        sitio = ServidorHTTP(lento)
        self.addCleanup(sitio.cerrar)
        ctx = contexto(self, self.o, f"http://127.0.0.1:{sitio.puerto}")
        hilo = threading.Thread(target=ctx.pedir, args=(f"http://127.0.0.1:{sitio.puerto}/lenta",))
        hilo.start()
        self.assertTrue(llega.wait(10))
        ctx.cerrar()
        sigue.set()
        hilo.join(10)
        self.assertIn("/lenta\t200", (ctx.carpeta / "peticiones.log").read_text())

    def test_un_error_que_llega_tarde_va_al_registro_y_no_a_la_pantalla(self):
        ctx = contexto(self, self.o)
        ctx.cerrar()
        with contextlib.redirect_stderr(io.StringIO()) as pantalla:
            ctx.registro.error("llega tarde")
        self.assertEqual(pantalla.getvalue(), "")
        self.assertIn("llega tarde", (ctx.carpeta / "registro.log").read_text())


if __name__ == "__main__":
    unittest.main()
