import http.client
import io
import json
import os
import re
import sys
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock
from urllib.parse import unquote, urlsplit

from ojodedios import cli, escaneo, programa
from ojodedios.informe.texto import orden_ojo
from ojodedios.modelo import Estado
from ojodedios.motor import Fase
from tests.laboratorio import carpeta_temporal

RAIZ = Path(__file__).resolve().parent.parent
MINIMO = "@programa: Acme S.A. (México)\n@autorizacion: https://acme.test/recompensas\nacme.test\n*.acme.test\n!pagos.acme.test\n"


def ojo(*argumentos):
    """Ejecuta la orden en este proceso. Devuelve (código, salida, errores)."""
    salida, errores = io.StringIO(), io.StringIO()
    with redirect_stdout(salida), redirect_stderr(errores):
        try:
            codigo = cli.principal([str(a) for a in argumentos])
        except SystemExit as e:
            codigo = e.code
    return codigo, salida.getvalue(), errores.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        mascara = os.umask(0o022)
        self.addCleanup(os.umask, mascara)
        self.enterContext(mock.patch.dict(os.environ))
        for pantalla in ("DISPLAY", "WAYLAND_DISPLAY"):  # que ninguna prueba abra una ventana a quien las pasa
            os.environ.pop(pantalla, None)
        self.carpeta = carpeta_temporal(self)
        self.salida = self.carpeta / "mis resultados"

    def alcance(self, texto=MINIMO, nombre="acme.txt"):
        ruta = self.carpeta / nombre
        ruta.write_text(texto, encoding="utf-8")
        return ruta

    def escaneos(self):
        return sorted(self.salida.glob("*/*")) if self.salida.exists() else []


class ConFasesFalsas(Base):
    """Las fases solo apuntan con qué opciones se las llamó: nada sale de la máquina."""

    def setUp(self):
        super().setUp()
        self.llamadas = []

        def fase(clave, activa=True, necesita=()):
            return Fase(clave, clave.capitalize(), lambda ctx: self.llamadas.append((clave, ctx.opciones)) or "ok", activa, necesita)
        fases = [fase("pasivo", activa=False), fase("dns"), fase("web", necesita=("dns",))]
        parche = mock.patch.object(escaneo, "FASES", fases)
        parche.start()
        self.addCleanup(parche.stop)

    @property
    def opciones(self):
        return self.llamadas[-1][1]


class Uso(ConFasesFalsas):
    def test_sin_argumentos_ensena_las_ordenes(self):
        codigo, salida, _ = ojo()
        self.assertEqual(codigo, 2)
        for orden in ("escanear", "continuar", "informe", "herramientas", "alcance"):
            self.assertIn(orden, salida)

    def test_version(self):
        self.assertRegex(ojo("--version")[1], r"^Eye of God \d+\.\d+\.\d+\n$")

    def test_no_queda_el_nombre_de_antes_en_ningun_sitio(self):
        ficheros = [RAIZ / "README.md", RAIZ / "alcance.ejemplo.txt", RAIZ / "eyeofgod", *(f for f in (RAIZ / "ojodedios").rglob("*") if f.suffix in (".py", ".css", ".js", ".html", ".svg"))]
        self.assertEqual([str(f.relative_to(RAIZ)) for f in ficheros if re.search(r"ojo ?de ?dios", f.read_text(encoding="utf-8").replace("ojodedios", ""), re.I)], [])

    def test_todo_lo_que_dice_esta_en_espanol(self):
        casos = [[], ["-h"], ["escanear", "-h"], ["continuar", "-h"], ["escanear"], ["nada"], ["--raro"], ["escanear", "x", "--ritmo"], ["escanear", "x", "--ritmo", "abc"],
                 ["escanear", "x", "--pasivo", "--profundo"], ["escanear", "x", "--raro"], ["escanear", "x", "--hilos", "1.5"]]
        for caso in casos:
            with self.subTest(caso):
                _, salida, errores = ojo(*caso)
                self.assertTrue(salida + errores)
                self.assertNotRegex((salida + errores).lower(), r"\b(usage|error|required|arguments?|invalid|choose|show|options|positional|expected|unrecognized|allowed|choice)\b")

    def test_un_dominio_no_es_un_alcance_y_explica_que_hacer(self):
        for argumento in ("acme.com", self.carpeta / "no-existe.txt", self.carpeta):
            with self.subTest(argumento):
                codigo, _, errores = ojo("escanear", argumento, "--salida", self.salida)
                self.assertEqual(codigo, 2)
                self.assertIn("@autorizacion:", errores)
                self.assertIn(orden_ojo("escanear", "acme.txt"), errores)
        self.assertEqual(self.llamadas, [])

    def test_un_alcance_mal_escrito_dice_la_linea(self):
        codigo, _, errores = ojo("escanear", self.alcance("acme.test\n*.com\n"), "--salida", self.salida)
        self.assertEqual(codigo, 2)
        self.assertIn("línea 2", errores)

    def test_rechaza_valores_que_no_valen_sin_llegar_a_empezar(self):
        for opcion, valor, motivo in (("--ritmo", "0", "ritmo"), ("--ritmo", "nan", "ritmo"), ("--hilos", "0", "hilos"), ("--proxy", "socks5://127.0.0.1:1", "http://"),
                                      ("--resolvers", "dns.google", "dns.google"), ("--resolvers", "1.1.1.1:99999", "99999"), ("--solo", "dns,xyz", "xyz"),
                                      ("--diccionario", self.carpeta / "nada.txt", "nada.txt"), ("--sin", "pasivo,dns,web", "ninguna fase"), ("--sin", "dns", "web")):
            with self.subTest(f"{opcion} {valor}"):
                codigo, _, errores = ojo("escanear", self.alcance(), "--salida", self.salida, opcion, valor)
                self.assertEqual(codigo, 2)
                self.assertIn(motivo, errores)
        self.assertEqual((self.llamadas, self.escaneos()), ([], []))


class Permiso(ConFasesFalsas):
    def test_sin_autorizacion_escrita_no_toca_al_objetivo(self):
        sin = self.alcance(MINIMO.replace("@autorizacion", "# @autorizacion"))
        codigo, _, errores = ojo("escanear", sin, "--salida", self.salida)
        self.assertEqual((codigo, self.llamadas), (2, []))
        self.assertIn("@autorizacion", errores)
        self.assertIn("--pasivo", errores)

    def test_el_modo_pasivo_no_la_necesita(self):
        sin = self.alcance(MINIMO.replace("@autorizacion", "# @autorizacion"))
        self.assertEqual(ojo("escanear", sin, "--salida", self.salida, "--pasivo")[0], 0)
        self.assertEqual([c for c, _ in self.llamadas], ["pasivo"])

    def test_el_ritmo_del_programa_es_un_maximo(self):
        for ritmo, argumentos, esperado in (("", [], 10), ("@ritmo: 5\n", [], 5), ("@ritmo: 5\n", ["--ritmo", "2"], 2), ("@ritmo: 5\n", ["--ritmo", "50"], 5), ("", ["--ritmo", "50"], 50)):
            with self.subTest(f"{ritmo!r} {argumentos}"):
                _, salida, _ = ojo("escanear", self.alcance(MINIMO + ritmo), "--salida", self.salida, *argumentos)
                self.assertEqual(self.opciones.ritmo, esperado)
                self.assertEqual("máximo" in salida, esperado == 5 and bool(argumentos))


class Portada(ConFasesFalsas):
    def test_un_escaneo_pasivo_no_habla_de_lo_que_no_va_a_usar(self):
        with mock.patch.object(cli.externas, "instalada", lambda nombre: nombre):
            _, pasivo, _ = ojo("escanear", self.alcance(), "--salida", self.salida, "--pasivo")
            _, normal, _ = ojo("escanear", self.alcance(), "--salida", self.salida)
        self.assertIn("pasivo, no envía nada al objetivo", pasivo)
        self.assertRegex(pasivo, r"Refuerzos +subfinder\n")
        self.assertNotIn("peticiones por segundo", pasivo)
        self.assertIn("normal, 10 peticiones por segundo", normal)
        self.assertIn("nmap", normal)


class Carpetas(ConFasesFalsas):
    def test_cada_escaneo_tiene_su_carpeta_privada_con_copia_del_alcance(self):
        for _ in range(2):
            self.assertEqual(ojo("escanear", self.alcance(), "--salida", self.salida)[0], 0)
        self.assertEqual(len(self.escaneos()), 2)
        for carpeta in self.escaneos():
            self.assertEqual(carpeta.parent.name, "acme-s-a-mexico")
            self.assertEqual((carpeta / "alcance.txt").read_text(encoding="utf-8"), MINIMO)
            self.assertEqual([p.name for p in (carpeta, *carpeta.iterdir()) if p.stat().st_mode & 0o077], [])

    def test_sin_nombre_de_programa_usa_el_del_fichero(self):
        ojo("escanear", self.alcance("@autorizacion: x\nacme.test\n", "Mi Objetivo.txt"), "--salida", self.salida)
        self.assertEqual(Estado.cargar(self.escaneos()[0] / "estado.json").programa, "Mi Objetivo")

    def test_varios_alcances_se_comprueban_todos_antes_de_empezar(self):
        bueno, otro = self.alcance(), self.alcance(MINIMO.replace("Acme", "Otra"), "otra.txt")
        self.assertEqual(ojo("escanear", bueno, self.alcance("*.com\n", "malo.txt"), "--salida", self.salida)[0], 2)
        self.assertEqual(self.llamadas, [])
        self.assertEqual(ojo("escanear", bueno, otro, "--salida", self.salida)[0], 0)
        self.assertEqual(sorted(c.parent.name for c in self.escaneos()), ["acme-s-a-mexico", "otra-s-a-mexico"])

    def test_el_diccionario_se_guarda_con_ruta_completa_para_poder_continuar_desde_otro_sitio(self):
        (self.carpeta / "rutas.txt").write_text("admin\n")
        with mock.patch.object(Path, "cwd", return_value=self.carpeta):
            ojo("escanear", self.alcance(), "--salida", self.salida, "--diccionario", os.path.relpath(self.carpeta / "rutas.txt"))
        self.assertTrue(Path(self.opciones.diccionario).is_absolute())

    def test_los_resolvers_pueden_venir_de_un_fichero(self):
        (self.carpeta / "dns.txt").write_text("# míos\n1.1.1.1\n\n9.9.9.9:53\n")
        ojo("escanear", self.alcance(), "--salida", self.salida, "--resolvers", self.carpeta / "dns.txt")
        self.assertEqual(self.opciones.resolvers, ["1.1.1.1", "9.9.9.9:53"])


class Continuar(ConFasesFalsas):
    def test_un_escaneo_completo_no_se_repite(self):
        ojo("escanear", self.alcance(), "--salida", self.salida)
        hechas = len(self.llamadas)
        codigo, salida, _ = ojo("continuar", self.escaneos()[0])
        self.assertEqual((codigo, len(self.llamadas)), (0, hechas))
        self.assertIn("completo", salida)

    def test_respeta_las_opciones_y_el_alcance_con_que_empezo(self):
        ojo("escanear", self.alcance(), "--salida", self.salida, "--ritmo", "3", "--sin", "web")
        carpeta = self.escaneos()[0]
        estado = json.loads((carpeta / "estado.json").read_text())
        estado["fases"]["dns"]["estado"] = "interrumpida"
        (carpeta / "estado.json").write_text(json.dumps(estado))
        self.alcance("otra.test\n")
        self.llamadas.clear()
        self.assertEqual(ojo("continuar", carpeta)[0], 0)
        self.assertEqual([(c, o.ritmo) for c, o in self.llamadas], [("dns", 3)])

    def test_una_carpeta_que_no_es_un_escaneo(self):
        (self.carpeta / "estado.json").write_text("{]")
        for orden in ("continuar", "informe"):
            for carpeta in (self.carpeta, self.carpeta / "nada"):
                with self.subTest(f"{orden} {carpeta.name}"):
                    codigo, _, errores = ojo(orden, carpeta)
                    self.assertEqual(codigo, 2)
                    self.assertIn(str(carpeta), errores)

    def test_informe_se_puede_rehacer(self):
        ojo("escanear", self.alcance(), "--salida", self.salida)
        informe = self.escaneos()[0] / "informe.html"
        informe.unlink()
        codigo, salida, _ = ojo("informe", self.escaneos()[0])
        self.assertEqual(codigo, 0)
        self.assertTrue(informe.is_file())
        self.assertIn(str(informe), salida)


class Consultas(Base):
    def test_herramientas_dice_cual_hay_y_donde_conseguir_las_que_faltan(self):
        falso = self.carpeta / "nuclei"
        falso.write_text("#!/bin/sh\n")
        falso.chmod(0o755)
        with mock.patch.dict(os.environ, {"PATH": str(self.carpeta)}):
            codigo, salida, _ = ojo("herramientas")
        self.assertEqual(codigo, 0)
        self.assertIn(str(falso), salida)
        self.assertRegex(salida, r"subfinder +no instalada")
        self.assertIn("https://github.com/projectdiscovery/subfinder", salida)
        self.assertNotIn("https://github.com/projectdiscovery/nuclei", salida)

    def test_alcance_explica_que_entiende_y_contesta_por_cada_url(self):
        fichero = self.alcance()
        codigo, salida, _ = ojo("alcance", fichero)
        self.assertEqual(codigo, 0)
        for dato in ("Acme S.A. (México)", "https://acme.test/recompensas", "*.acme.test", "pagos.acme.test"):
            self.assertIn(dato, salida)
        codigo, salida, _ = ojo("alcance", fichero, "https://www.acme.test/x", "pagos.acme.test", "acme.test:8443")
        self.assertEqual(codigo, 1)
        self.assertRegex(salida, r"dentro +https://www.acme.test/x\n *fuera +pagos.acme.test\n *dentro +acme.test:8443")
        self.assertEqual(ojo("alcance", fichero, "acme.test")[0], 0)

    def test_avisa_de_las_exclusiones_que_no_quitan_nada(self):
        fichero = self.alcance(MINIMO + "\n!pagos\n!pagos.acme.con")
        aviso = r"no quitan nada[^\n]*errata[^\n]*pagos, pagos\.acme\.con"
        self.assertRegex(ojo("alcance", fichero)[1], aviso)
        with mock.patch.object(escaneo, "FASES", []):
            self.assertRegex("".join(ojo("escanear", fichero)[1:]), aviso)
        self.assertNotIn("no quitan nada", ojo("alcance", self.alcance())[1])


class Ventana(Base):
    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.object(cli, "RESULTADOS", self.carpeta / "resultados"))

    def test_abre_su_propia_ventana(self):
        with mock.patch.object(programa, "ventana", create=True) as ventana, mock.patch("webbrowser.open") as navegador:
            ventana.abrir.return_value = 0
            self.assertEqual(ojo("abrir"), (0, "", ""))
        ventana.abrir.assert_called_once_with(self.carpeta / "resultados")
        navegador.assert_not_called()

    def test_con_pantalla_basta_con_el_nombre_del_programa(self):
        for pantalla in ("DISPLAY", "WAYLAND_DISPLAY"):
            with self.subTest(pantalla), mock.patch.dict(os.environ, {pantalla: ":0"}), mock.patch.object(programa, "ventana", create=True) as ventana:
                ventana.abrir.return_value = 0
                self.assertEqual(ojo(), (0, "", ""))
                ventana.abrir.assert_called_once()

    def test_sin_las_piezas_de_la_ventana_se_abre_en_el_navegador_y_lo_dice(self):
        vieja = mock.Mock(require_version=mock.Mock(side_effect=ValueError("Namespace WebKit not available for version 6.0")))
        for pieza in (None, vieja):  # sin PyGObject, y con PyGObject pero sin WebKitGTK
            with self.subTest(pieza), mock.patch.dict(sys.modules, {"gi": pieza}), mock.patch("webbrowser.open", side_effect=KeyboardInterrupt) as navegador:
                codigo, salida, errores = ojo("abrir")
                self.assertEqual((codigo, errores, navegador.call_count), (0, "", 1))
                self.assertRegex(salida, "(?s)faltan.*WebKitGTK.*navegador")

    def test_la_pagina_que_nadie_mira_se_cierra_sola_pero_no_a_medio_escanear(self):
        def navegador(direccion):
            sitio, _, clave = re.search(r'url=http://([^"]+)', Path(unquote(urlsplit(direccion).path)).read_text())[1].partition("/#")
            conexion = http.client.HTTPConnection(sitio, timeout=5)
            conexion.request("POST", "/api/escanear", json.dumps({"objetivo": "127.0.0.1", "permiso": "mio", "modo": "normal"}), {"X-Clave": clave, "Content-Type": "application/json", "Origin": f"http://{sitio}"})
            self.assertEqual(conexion.getresponse().status, 200)
            conexion.close()
            return True
        with mock.patch.object(escaneo, "FASES", [Fase("web", "Sitios", lambda c: time.sleep(0.6) or "ok")]), mock.patch.object(cli, "ABANDONO", 0.2), mock.patch("webbrowser.open", navegador):
            codigo, salida, _ = ojo("abrir", "--navegador")
        self.assertEqual(codigo, 0)
        self.assertIn("cerrada", salida)
        estado, = (self.carpeta / "resultados").glob("*/*/estado.json")
        self.assertTrue(json.loads(estado.read_text())["fin"])

    def test_abre_el_navegador_sin_ensenar_la_clave_y_se_cierra_con_ctrl_c(self):
        """La clave no puede ir en la orden que lanza el navegador: ahí la lee cualquiera con cuenta en el equipo."""
        vistas = []

        def navegador(direccion):
            puerta = Path(unquote(urlsplit(direccion).path))
            sitio, _, clave = re.search(r'url=http://([^"]+)', puerta.read_text())[1].partition("/#")
            conexion = http.client.HTTPConnection(sitio, timeout=5)
            conexion.request("GET", "/api/inicio", headers={"X-Clave": clave})
            vistas.append((conexion.getresponse().status, clave in direccion, puerta.stat().st_mode & 0o077, sitio, puerta))
            conexion.close()
            raise KeyboardInterrupt
        with mock.patch("webbrowser.open", navegador), redirect_stdout(io.StringIO()):
            self.assertEqual(cli.principal(["abrir", "--navegador"]), 0)
        (estado, a_la_vista, para_otros, sitio, puerta), = vistas
        self.assertEqual((estado, a_la_vista, para_otros, puerta.exists()), (200, False, 0, False))
        with self.assertRaises(ConnectionRefusedError):
            http.client.HTTPConnection(sitio, timeout=5).connect()


class Guia(unittest.TestCase):
    """La guía y el ejemplo se quedan viejos sin que nadie se entere, salvo que algo los compruebe."""

    def test_el_alcance_de_ejemplo_vale_y_cumple_lo_que_dicen_sus_comentarios(self):
        ejemplo = RAIZ / "alcance.ejemplo.txt"
        codigo, salida, _ = ojo("alcance", ejemplo, "acme.example", "www.acme.example", "https://acme.example/tienda", "api.acme-socios.example:8443", "198.51.100.40", "https://beta.acme.test/app/inicio")
        self.assertEqual(codigo, 0, salida)
        for fuera in ("pagos.acme.example", "x.legado.acme.example", "https://acme.example/cuenta/borrar", "http://acme.example/cuenta/borrar", "api.acme-socios.example:443", "198.51.100.200", "https://beta.acme.test/otra", "ajeno.example"):
            with self.subTest(fuera):
                self.assertEqual(ojo("alcance", ejemplo, fuera)[0], 1)

    def test_nombra_todas_las_opciones_ordenes_y_fases_y_ninguna_que_no_exista(self):
        guia = (RAIZ / "README.md").read_text(encoding="utf-8")
        ordenes = re.findall(r"(?m)^ {4}([a-z]+)  ", ojo("--help")[1])
        ayuda = "".join(ojo(orden, "--help")[1] for orden in ordenes)
        self.assertEqual(set(re.findall(r"--[a-z][a-z-]+", guia)), set(re.findall(r"--[a-z][a-z-]+", ayuda)) - {"--help"})
        self.assertLessEqual(set(ordenes), set(re.findall(r"`eyeofgod ([a-z]+)", guia)))
        self.assertLessEqual({f.clave for f in escaneo.FASES}, set(re.findall(r"`([a-z]+)`", guia)))


if __name__ == "__main__":
    unittest.main()
