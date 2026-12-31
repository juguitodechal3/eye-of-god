"""El grafo de un escaneo: que se lea con diez equipos y con mil, y que lo que diga el objetivo no lo rompa."""

import json
import re
import subprocess
import sys
import time
import unittest

from ojodedios.informe import grafo
from ojodedios.modelo import Estado, Hallazgo
from tests import test_ventana

PAGINA = """
import gi, sys
gi.require_version("Gtk", "4.0"); gi.require_version("WebKit", "6.0")
from gi.repository import GLib, Gtk, WebKit
Gtk.init()
vista, bucle = WebKit.WebView(), GLib.MainLoop()
Gtk.Window(default_width=1200, default_height=760, child=vista).present()
def contesta(_, r):
    print(vista.evaluate_javascript_finish(r).to_string())
    bucle.quit()
vista.connect("load-changed", lambda _, e: e == WebKit.LoadEvent.FINISHED and vista.evaluate_javascript(sys.argv[2], -1, None, None, None, contesta))
vista.load_uri(f"file://{sys.argv[1]}")
bucle.run()
"""
# Lo que se ve de cada punto, y cuántos nombres de los que se ven se pisan.
AYUDAS = """
const de = (id) => document.getElementById(id), svg = de("lienzo"), marco = svg.getBoundingClientRect();
const puntos = () => [...svg.querySelectorAll(".nodo")].filter((n) => n.getBoundingClientRect().width);
const dentro = (c) => c.left >= marco.left && c.right <= marco.right && c.top >= marco.top && c.bottom <= marco.bottom;
const letreros = () => puntos().flatMap((n) => [...n.querySelectorAll("text")]).map((t) => t.getBoundingClientRect()).filter((c) => c.width && dentro(c));
const pisados = () => { const c = letreros(); let n = 0; c.forEach((a, i) => c.slice(i + 1).forEach((b) => { n += Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 1; })); return n; };
const boton = (texto) => [...document.querySelectorAll("button")].find((b) => b.textContent === texto).click();
const nombres = JSON.parse(de("datos").textContent).nodos.map((n) => n.etiqueta), punto = (texto) => svg.querySelector(`[data-n="${nombres.indexOf(texto)}"]`), nombre = (n) => nombres[n.dataset.n];
const buscar = (texto) => { de("buscar").value = texto; de("buscar").dispatchEvent(new Event("input")); };
const lejos = (n) => { const c = n.getBoundingClientRect(); return Math.round(Math.hypot((c.left + c.right) / 2 - (marco.left + marco.right) / 2, (c.top + c.bottom) / 2 - (marco.top + marco.bottom) / 2)); };
"""


# Cierra antes de tiempo el bloque de los datos, y no deja que se cierre nunca.
MALOS = ["</script><img src=x>", "<!--<script>"]


def maquina() -> Estado:
    """Como las de un laboratorio: una IP con de todo y títulos largos."""
    e = Estado("Laboratorio")
    e.ips = {"10.10.11.5": {"puertos": {str(p): {"servicio": "http-proxy", "version": "1.2.3"} for p in range(8000, 8015)}}}
    e.webs = {f"http://10.10.11.5:{p}": {"host": "10.10.11.5"} for p in (8000, 8001, 8002)}
    for n in range(24):
        e.agregar(Hallazgo(f"tipo-{n}", f"Un fallo con un nombre de los largos, el número {n}", ("media", "baja", "info")[n % 3], "confirmada", f"http://10.10.11.5:{8000 + n % 3}"))
    e.agregar(Hallazgo("rce", "Ejecución de órdenes", "critica", "confirmada", "http://10.10.11.5:8001", url="http://10.10.11.5:8001/x"))
    return e


def empresa(cuantos: int) -> Estado:
    """Muchos subdominios, cada uno con su IP y su web. Solo tienen fallos unos pocos, y no son los primeros por orden alfabético."""
    e = Estado("Empresa")
    e.subdominios = {f"host-{n:05}.acme.test": {"ips": [f"10.{n // 65536}.{n // 256 % 256}.{n % 256}"]} for n in range(cuantos)}
    e.ips = {ip: {"puertos": {}} for info in e.subdominios.values() for ip in info["ips"]}
    e.webs = {f"https://{host}": {"host": host} for host in e.subdominios}
    for n in range(cuantos - 20, cuantos):
        e.agregar(Hallazgo("xss", f"Fallo de {n}", "critica" if n == cuantos - 7 else "media", "confirmada", f"https://host-{n:05}.acme.test"))
    return e


class Datos(unittest.TestCase):
    def test_no_tarda_con_miles_de_equipos(self):
        antes = time.process_time()
        datos = grafo.datos_grafo(empresa(12_000))
        self.assertLess(time.process_time() - antes, 2)
        self.assertEqual(len(datos["nodos"]), 1 + 3 * 12_000 + 20)

    def test_un_equipo_que_ya_cuelga_de_su_nombre_no_cuelga_tambien_del_programa(self):
        e = empresa(1)
        e.ips["10.9.9.9"] = {"puertos": {}}
        suyas = {(a["de"], a["a"]) for a in grafo.datos_grafo(e)["aristas"] if a["a"].startswith("ip:")}
        self.assertEqual(suyas, {("sub:host-00000.acme.test", "ip:10.0.0.0"), ("prog", "ip:10.9.9.9")})

    def test_lo_que_dice_el_objetivo_no_se_sale_de_los_datos(self):
        e = maquina()
        for malo in MALOS:
            e.agregar(Hallazgo(malo, malo, "alta", "confirmada", "http://10.10.11.5:8000", url="http://10.10.11.5:8000/<!--"))
        html = grafo.renderizar_html(e)
        datos = re.search(r'<script id="datos" type="application/json">(.*?)</script>', html, re.S)[1]
        self.assertNotIn("<", datos)
        self.assertLess(set(MALOS), {n["etiqueta"] for n in json.loads(datos)["nodos"]})
        self.assertIn("default-src &#x27;none&#x27;", html)


class Pagina(test_ventana.EnPantallaAparte):
    def ver(self, estado: Estado, pregunta: str):
        """Lo que contesta la página, ya abierta, a esa pregunta en JavaScript."""
        ruta = grafo.guardar(estado, self.casa / "grafo.html")
        r = subprocess.run([sys.executable, "-c", PAGINA, str(ruta), f"JSON.stringify((() => {{ {AYUDAS} {pregunta} }})())"], env=self.entorno, capture_output=True, text=True, timeout=40)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_con_una_maquina_se_ve_entero_y_no_se_pisa_ningun_nombre(self):
        v = self.ver(maquina(), "return { puntos: puntos().length, letreros: letreros().length, pisados: pisados(), alto: Math.min(...letreros().map((c) => c.height)) };")
        self.assertEqual((v["puntos"], v["letreros"], v["pisados"]), (45, 45, 0), v)
        self.assertGreater(v["alto"], 9)

    def test_con_mil_subdominios_se_abre_enseguida_y_por_lo_mas_grave(self):
        v = self.ver(empresa(1000), """
const listo = performance.now(), grave = punto("Fallo de 993");
return { listo, puntos: puntos().length, pisados: pisados(), alto: Math.min(...letreros().map((c) => c.height)), grave: Boolean(grave && dentro(grave.getBoundingClientRect())), letreros: letreros().length,
  entero: (boton("Ver entero"), puntos().every((n) => dentro(n.querySelector("path").getBoundingClientRect()))) };""")
        self.assertLess(v["listo"], 5000)
        self.assertEqual((v["puntos"], v["pisados"], v["grave"], v["entero"]), (3021, 0, True, True), v)
        self.assertGreater(v["alto"], 9)
        self.assertGreater(v["letreros"], 10)

    def test_buscar_lleva_a_lo_que_se_busca_y_dice_con_que_se_relaciona(self):
        v = self.ver(empresa(1000), """
buscar("HOST-00777");
const cuantos = de("cuantos").textContent, tenues = svg.querySelectorAll(".nodo:not(.coincide)").length;
de("buscar").dispatchEvent(new KeyboardEvent("keydown", { key: "Enter" }));
const elegido = nombre(svg.querySelector(".elegido")), a_un_lado = lejos(svg.querySelector(".elegido")), suyo = de("detalle").innerText;
[...de("detalle").querySelectorAll("button")].find((b) => b.textContent.includes("10.0.3.9")).click();
return { cuantos, tenues, elegido, lejos: a_un_lado, suyo, despues: nombre(svg.querySelector(".elegido")), lejos_despues: lejos(svg.querySelector(".elegido")), nada: (buscar("zzz"), de("cuantos").textContent) };""")
        self.assertEqual((v["cuantos"], v["tenues"]), ("2 encontrados", 3019))
        self.assertIn("host-00777.acme.test", v["elegido"])
        self.assertIn("10.0.3.9", v["suyo"])
        self.assertEqual(v["despues"], "10.0.3.9")
        self.assertLess(max(v["lejos"], v["lejos_despues"]), 30)
        self.assertEqual(v["nada"], "Nada con ese nombre")

    def test_se_acerca_donde_esta_el_raton_y_arrastrar_no_elige(self):
        v = self.ver(maquina(), """
const n = punto("10.10.11.5:8002"), donde = () => { const c = n.querySelector("path").getBoundingClientRect(); return [(c.left + c.right) / 2, (c.top + c.bottom) / 2, c.width]; };
const raton = (tipo, x, y, mas) => n.dispatchEvent(new PointerEvent(tipo, { bubbles: true, clientX: x, clientY: y, ...mas }));
const antes = donde();
n.dispatchEvent(new WheelEvent("wheel", { bubbles: true, cancelable: true, clientX: antes[0], clientY: antes[1], deltaY: -300 }));
const cerca = donde();
raton("pointerdown", 300, 300); raton("pointermove", 340, 280); raton("pointermove", 360, 270); raton("pointerup", 360, 270); raton("click", 360, 270);
const arrastrado = donde(), elegidos = svg.querySelectorAll(".elegido").length;
raton("pointermove", 500, 500);
return { antes, cerca, arrastrado, elegidos, suelto: donde() };""")
        self.assertGreater(v["cerca"][2], v["antes"][2] * 1.4)
        for a, b in zip(v["antes"][:2], v["cerca"]):
            self.assertAlmostEqual(a, b, delta=1)
        self.assertAlmostEqual(v["arrastrado"][0] - v["cerca"][0], 60, delta=1)
        self.assertAlmostEqual(v["arrastrado"][1] - v["cerca"][1], -30, delta=1)
        self.assertEqual((v["elegidos"], v["suelto"]), (0, v["arrastrado"]))

    def test_solo_lo_que_lleva_a_un_fallo(self):
        v = self.ver(empresa(300), "de('solo-fallos').click(); const con = puntos().length, leidos = letreros().length, p = pisados(); de('solo-fallos').click(); return { con, leidos, pisados: p, sin: puntos().length };")
        self.assertEqual((v["con"], v["pisados"], v["sin"]), (1 + 3 * 20, 0, 1 + 3 * 300 + 20))
        self.assertEqual(v["leidos"], v["con"])  # se juntan para que se lean todos, no se quedan donde estaban

    def test_la_ruta_critica_va_del_programa_al_peor_fallo(self):
        v = self.ver(maquina(), "boton('Resaltar ruta crítica'); return [...svg.querySelectorAll('.en-ruta')].map(nombre).sort();")
        self.assertEqual(v, ["10.10.11.5", "10.10.11.5:8001", "Ejecución de órdenes", "Laboratorio"])
        sin_graves = empresa(3)
        sin_graves.hallazgos.clear()
        self.assertEqual(self.ver(sin_graves, "return [...document.querySelectorAll('button')].filter((b) => b.textContent.includes('ruta') && !b.hidden).length;"), 0)

    def test_el_equipo_que_comparten_varios_nombres_queda_en_medio_de_ellos(self):
        e = empresa(60)
        for n, info in enumerate(e.subdominios.values()):
            info["ips"] = ["10.0.0.1"] if n % 2 else info["ips"]
        v = self.ver(e, """
const centro = (n) => { const c = n.querySelector("path").getBoundingClientRect(); return [(c.left + c.right) / 2, (c.top + c.bottom) / 2]; };
const [x, y] = centro(punto("10.0.0.1")), a = (n) => { const [p, q] = centro(punto(`host-${String(n).padStart(5, "0")}.acme.test`)); return Math.hypot(p - x, q - y); };
const media = (l) => l.reduce((s, n) => s + n, 0) / l.length, todos = [...Array(60).keys()];
return [media(todos.filter((n) => n % 2).map(a)), media(todos.filter((n) => !(n % 2)).map(a))];""")
        self.assertLess(v[0] * 1.5, v[1])

    def test_lo_que_dice_el_objetivo_no_deja_la_pagina_en_blanco(self):
        for malo in MALOS:
            with self.subTest(malo):
                e = maquina()
                e.agregar(Hallazgo("x", malo, "alta", "confirmada", "http://10.10.11.5:8000"))
                v = self.ver(e, f"punto({json.dumps(malo)}).dispatchEvent(new MouseEvent('click', {{ bubbles: true }})); return [puntos().length, document.images.length, de('detalle').innerText];")
                self.assertEqual(v[:2], [46, 0])
                self.assertIn(malo, v[2])


if __name__ == "__main__":
    unittest.main()
