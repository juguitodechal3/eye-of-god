"""La ventana de verdad, en una pantalla que no se ve: el escritorio de quien pasa las pruebas ni se entera."""

import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import time
import unittest
from pathlib import Path

from tests.laboratorio import carpeta_temporal

RAIZ = Path(__file__).resolve().parent.parent
SIN_GTK = subprocess.run([sys.executable, "-c", "import gi; gi.require_version('Gtk', '4.0'); gi.require_version('WebKit', '6.0')"], capture_output=True).returncode
# Lo que comparten todas: el programa sin abrir, y cómo esperar a algo sin parar la ventana.
PREPARAR = """
import json, os, sys, time
from pathlib import Path
from ojodedios import escaneo, gustos
from ojodedios.motor import Fase
from ojodedios.programa import ventana
from ojodedios.programa.pedido import leer
from ojodedios.programa.servidor import Servidor
from ojodedios.ritmo import Cancelado
from gi.repository import GLib, Gtk, WebKit

gustos.FICHERO = Path(sys.argv[1]).with_name("gustos.json")
programa = ventana.Programa(Path(sys.argv[1]))

def decir(**cosas):
    print(json.dumps(cosas), flush=True)

def cuando(mira, hacer):
    fin = time.monotonic() + 8
    def probar():
        if mira():
            hacer()
        elif time.monotonic() > fin:
            decir(error="se acabó el tiempo")
            os._exit(3)
        else:
            return True
    GLib.timeout_add(20, probar)

def larga(ctx):
    ctx.cancelado.wait(30)
    raise Cancelado

def escaneando(hacer):
    escaneo.FASES[:] = [Fase("a", "Larga", larga)]
    programa.trabajo.escanear(leer({"objetivo": "127.0.0.1", "permiso": "mio", "modo": "normal"}))
    cuando(lambda: programa.trabajo.avance()["fases"][0]["estado"] == "curso", hacer)

inicios, inicio = [], Servidor.LEER["inicio"]
Servidor.LEER["inicio"] = lambda *a: inicios.append(1) or inicio(*a)

def abierta():
    return inicios  # la página funciona: ha pedido con su clave lo que enseña al empezar

def con_prisa():  # en una pantalla que no se ve habría una imagen por segundo
    crear = ventana.Programa._crear_vista
    def nueva(yo):
        vista = crear(yo)
        vista.get_user_content_manager().add_script(WebKit.UserScript.new("window.requestAnimationFrame = (hacer) => setTimeout(() => hacer(performance.now()), 16)",
            WebKit.UserContentInjectedFrames.TOP_FRAME, WebKit.UserScriptInjectionTime.START, None, None))
        return vista
    ventana.Programa._crear_vista = nueva

def preguntar(codigo, hacer):
    programa.vista.evaluate_javascript(f"JSON.stringify({codigo})", -1, None, None, None, lambda vista, r: hacer(json.loads(vista.evaluate_javascript_finish(r).to_string())))

def cuando_js(mira, hacer):
    visto = []
    def probar():
        preguntar(f"Boolean({mira})", visto.append)
        return any(visto)
    cuando(probar, hacer)

def boton(texto):
    def buscar(pieza):
        if isinstance(pieza, Gtk.Button) and pieza.get_label() == texto:
            return pieza
        hija = pieza.get_first_child()
        while hija:
            if encontrado := buscar(hija):
                return encontrado
            hija = hija.get_next_sibling()
    return next(filter(None, map(buscar, Gtk.Window.list_toplevels())), None)
"""


@unittest.skipIf(SIN_GTK or not shutil.which("gtk4-broadwayd"), "hacen falta PyGObject, WebKitGTK 6 y gtk4-broadwayd")
class EnPantallaAparte(unittest.TestCase):
    def setUp(self):
        self.casa, tuberias = carpeta_temporal(self), carpeta_temporal(self)
        self.entorno = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")} | {
            "GDK_BACKEND": "broadway", "BROADWAY_DISPLAY": ":7", "XDG_RUNTIME_DIR": str(tuberias), "HOME": str(self.casa), "GTK_A11Y": "none",
            "GSETTINGS_BACKEND": "memory", "DBUS_SESSION_BUS_ADDRESS": "disabled:",
            "PULSE_SERVER": f"unix:{tuberias}/nadie", "GST_PLUGIN_FEATURE_RANK": "alsasink:NONE"}  # y que tampoco se oiga
        pantalla = subprocess.Popen(["gtk4-broadwayd", "-u", str(tuberias / "web"), ":7"], env=self.entorno, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(pantalla.wait)
        self.addCleanup(pantalla.kill)
        while not (tuberias / "broadway8.socket").exists():
            time.sleep(0.01)

    def lanzar(self, codigo, *delante):
        proceso = subprocess.Popen([*delante, sys.executable, "-c", f"{PREPARAR}{codigo}\nsys.exit(programa.run([]))", str(self.casa / "resultados")],
                                   cwd=RAIZ, env=self.entorno, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(proceso.communicate)
        self.addCleanup(proceso.kill)
        return proceso

    def acabar(self, proceso):
        """Lo que ha dicho y con qué código ha salido."""
        salida, errores = proceso.communicate(timeout=30)
        self.assertNotIn("Traceback", errores)
        self.assertNotRegex(errores, "deprecated|instead|CRITICAL")  # lo vería quien la abra desde la terminal
        return [json.loads(l) for l in salida.splitlines()], proceso.returncode

    def guardados(self):
        return [json.loads(f.read_text())["fases"]["a"]["estado"] for f in (self.casa / "resultados").glob("*/*/estado.json")]


class Abrir(EnPantallaAparte):
    def test_ensena_el_programa_y_al_cerrarla_se_acaba(self):
        proceso = self.lanzar("cuando(abierta, lambda: (decir(titulo=programa.ventana.get_title()), programa.ventana.close()))")
        self.assertEqual(self.acabar(proceso), ([{"titulo": "Eye of God"}], 0))
        self.assertEqual([f.name for f in self.casa.rglob("*") if f.is_file()], [])  # nada de lo que se ve queda en el disco

    def test_sin_pantalla_lo_dice_sin_mas(self):
        del self.entorno["GDK_BACKEND"], self.entorno["BROADWAY_DISPLAY"]
        final = subprocess.run([sys.executable, "eyeofgod", "abrir"], cwd=RAIZ, env=self.entorno, capture_output=True, text=True, timeout=30)
        self.assertEqual((final.returncode, final.stdout), (2, ""))
        self.assertIn("no hay ninguna pantalla", final.stderr)
        self.assertNotIn("Traceback", final.stderr)

    @unittest.skipUnless(shutil.which("dbus-run-session"), "hace falta dbus-run-session")
    def test_si_ya_esta_abierta_no_abre_otra(self):
        del self.entorno["DBUS_SESSION_BUS_ADDRESS"]
        proceso = self.lanzar("""
import subprocess
veces = []
programa.connect("activate", lambda _: veces.append(1))
def otra():
    segunda = subprocess.Popen([sys.executable, "-c", "import sys; from pathlib import Path; from ojodedios.programa import ventana; sys.exit(ventana.Programa(Path(sys.argv[1])).run([]))", sys.argv[1]])
    cuando(lambda: segunda.poll() is not None and len(veces) > 1, lambda: (decir(segunda=segunda.returncode, ventanas=len(programa.get_windows())), programa.ventana.close()))
cuando(abierta, otra)""", "dbus-run-session", "--")
        self.assertEqual(self.acabar(proceso), ([{"segunda": 0, "ventanas": 1}], 0))


class Avisos(EnPantallaAparte):
    def test_uno_por_escaneo_sin_pisar_el_de_antes(self):
        """Con varios en la cola, el aviso del segundo no puede borrar el del primero."""
        proceso = self.lanzar("""
avisos = []
def avisar():
    programa.send_notification = lambda cual, aviso: avisos.append(cual)
    programa.ventana.is_active = lambda: False  # como si se estuviera en otra ventana, que es cuando avisa
    for n in (1, 2):
        programa._avisar({"id": f"acme/{n}", "programa": "Acme", "animo": "fin", "resumen": "", "aviso": "", "severidades": {"alta": 1}})
    decir(avisos=len(avisos), distintos=len(set(avisos)))
    programa.ventana.close()
cuando(abierta, avisar)""")
        self.assertEqual(self.acabar(proceso), ([{"avisos": 2, "distintos": 2}], 0))


class Cerrar(EnPantallaAparte):
    def test_con_un_escaneo_en_marcha_pregunta_antes_de_cerrar(self):
        proceso = self.lanzar("""
def pulsar():
    decir(sigue=programa.trabajo.en_marcha, visible=programa.ventana.get_visible())
    boton("Parar y cerrar").emit("clicked")
cuando(abierta, lambda: escaneando(lambda: (programa.ventana.close(), cuando(lambda: boton("Parar y cerrar"), pulsar))))""")
        self.assertEqual(self.acabar(proceso), ([{"sigue": True, "visible": True}], 0))
        self.assertEqual(self.guardados(), ["interrumpida"])

    def test_si_se_dice_que_no_sigue_como_estaba(self):
        proceso = self.lanzar("""
def negar():
    boton("Seguir escaneando").emit("clicked")
    cuando(lambda: not boton("Seguir escaneando"), lambda: (decir(sigue=programa.trabajo.en_marcha, visible=programa.ventana.get_visible()), os._exit(0)))
cuando(abierta, lambda: escaneando(lambda: (programa.ventana.close(), cuando(lambda: boton("Seguir escaneando"), negar))))""")
        self.assertEqual(self.acabar(proceso)[0], [{"sigue": True, "visible": True}])

    def test_si_paran_el_proceso_se_guarda_lo_hecho(self):
        proceso = self.lanzar("cuando(abierta, lambda: escaneando(lambda: decir(listo=True)))")
        proceso.stdout.readline()
        proceso.send_signal(signal.SIGTERM)
        self.assertEqual(self.acabar(proceso)[1], 0)
        self.assertEqual(self.guardados(), ["interrumpida"])


class Personalizar(EnPantallaAparte):
    GESTOS = """
con_prisa()
def ver(paso, seguir):
    preguntar('''(() => { const de = (id) => document.getElementById(id); return {
      vista: document.body.dataset.vista, entrada: "entrada" in document.body.dataset, mira: de("ojo").getAttribute("aria-label").match(/de ([^,]+),/)[1], presenta: de("presenta").textContent.split(" ")[0],
      oro: getComputedStyle(document.documentElement).getPropertyValue("--oro").trim(), marcado: document.querySelector("[name=dios]:checked")?.value ?? null }; })()''', lambda dicho: (decir(paso=paso, **dicho), seguir()))
def pulsar(que, seguir):
    preguntar(f"Boolean(document.querySelector('{que}').click())", lambda _: seguir())
def tecla(cual, seguir, **mas):
    preguntar(f"document.activeElement.dispatchEvent(new KeyboardEvent('keydown', {{ key: '{cual}', bubbles: true, ...{json.dumps(mas)} }}))", lambda _: seguir())
"""

    def test_elegir_a_otro_lo_cambia_todo_y_se_queda(self):
        (self.casa / "gustos.json").write_text('{"intro": false}')
        proceso = self.lanzar(self.GESTOS + """
def recargar():
    inicios.clear()
    programa.vista.reload()
    cuando(abierta, lambda: ver("otra vez", programa.ventana.close))
def elegido():
    ver("elegido", lambda: tecla("Escape", lambda: ver("fuera", recargar)))
def elegir():
    pulsar("[name=dios][value=kratos]", lambda: cuando(lambda: gustos.cargar().dios == "kratos", elegido))
cuando(abierta, lambda: ver("abierta", lambda: pulsar("#ir-a-personalizar", lambda: cuando_js("document.querySelectorAll('[name=dios]').length === 8", lambda: ver("dentro", elegir)))))""")
        zeus, kratos = ({"mira": n, "presenta": n, "oro": oro, "marcado": n.lower(), "entrada": False} for n, oro in (("Zeus", "#ffc400"), ("Kratos", "#f0372b")))
        self.assertEqual(self.acabar(proceso), ([zeus | {"paso": "abierta", "vista": "inicio", "marcado": None}, zeus | {"paso": "dentro", "vista": "personalizar"},
                                                 kratos | {"paso": "elegido", "vista": "personalizar"}, kratos | {"paso": "fuera", "vista": "inicio"}, kratos | {"paso": "otra vez", "vista": "inicio", "marcado": None}], 0))

    def test_la_intro_se_puede_ver_otra_vez_desde_ahi(self):
        (self.casa / "gustos.json").write_text('{"intro": false, "dios": "odin", "lema": "Uno mío"}')
        proceso = self.lanzar(self.GESTOS + """
def sigue_aqui():
    cuando_js("!('entrada' in document.body.dataset)", lambda: ver("acabada", programa.ventana.close))
def en_marcha():
    preguntar("document.getElementById('lema').textContent", lambda lema: (decir(lema=lema), ver("intro", lambda: tecla("Escape", sigue_aqui))))
cuando(abierta, lambda: tecla(",", lambda: cuando_js("document.querySelector('[name=dios]')", lambda: pulsar("#ver-intro", lambda: cuando_js("'entrada' in document.body.dataset", en_marcha))), ctrlKey=True))""")
        odin = {"mira": "Odín", "presenta": "Odín", "oro": "#9fd4ff", "marcado": "odin", "vista": "personalizar"}
        self.assertEqual(self.acabar(proceso), ([{"lema": "Uno mío"}, odin | {"paso": "intro", "entrada": True}, odin | {"paso": "acabada", "entrada": False}], 0))

    def test_lo_que_no_se_pudo_guardar_se_guarda_a_la_siguiente(self):
        (self.casa / "gustos.json").write_text('{"intro": false}')
        proceso = self.lanzar(self.GESTOS + """
bueno, averia = gustos.FICHERO, "document.getElementById('averia').textContent"
def acabar():
    ver("guardado", lambda: (decir(dios=gustos.cargar().dios), programa.ventana.close()))
def otra_vez():
    gustos.FICHERO = bueno
    pulsar("#ir-a-personalizar", lambda: pulsar("[name=letras][value=griego]", lambda: cuando(lambda: gustos.cargar().letras == "griego", acabar)))
def fuera():
    ver("fuera", lambda: preguntar(averia, lambda dicho: (decir(dicho="/dev/null" in dicho), otra_vez())))
def romper():
    gustos.FICHERO = Path("/dev/null/gustos.json")
    pulsar("[name=dios][value=kratos]", lambda: cuando_js(averia, lambda: tecla("Escape", lambda: cuando_js("document.body.dataset.vista === 'inicio' && " + averia, fuera))))
cuando(abierta, lambda: pulsar("#ir-a-personalizar", lambda: cuando_js("document.querySelector('[name=dios]')", romper)))""")
        kratos = {"mira": "Kratos", "presenta": "Kratos", "oro": "#f0372b", "marcado": "kratos", "entrada": False}
        self.assertEqual(self.acabar(proceso), ([kratos | {"paso": "fuera", "vista": "inicio"}, {"dicho": True}, kratos | {"paso": "guardado", "vista": "personalizar"}, {"dios": "kratos"}], 0))

    def test_la_clave_de_una_ia_se_pega_se_prueba_y_no_se_vuelve_a_ver(self):
        """Pega una clave mala y luego una buena. Nada de lo que se escribe ahí va con los gustos ni se queda en la página."""
        (self.casa / "gustos.json").write_text('{"intro": false}')
        proceso = self.lanzar(self.GESTOS + """
import http.server, threading
from ojodedios.oraculo import llaves, motores
class Google(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        vale = self.headers["Authorization"] == "Bearer buena-123"
        self.send_response(200 if vale else 401)
        self.end_headers()
        self.wfile.write(b'{"data": [{"id": "models/gemini-9-flash"}, {"id": "models/gemini-9-pro"}]}' if vale else b'{"error": {"message": "API key not valid: mala-123"}}')
    def log_message(self, *_): pass
google = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Google)
threading.Thread(target=google.serve_forever, daemon=True).start()
motores.SITIOS["gemini"] = f"http://127.0.0.1:{google.server_address[1]}"
llaves.FICHERO = Path(sys.argv[1]).with_name("claves") / "claves-ia.json"
CAJA = "document.getElementById('llave')"
DICE = CAJA + ".querySelector('[role=status]').textContent"
def mirar(paso, seguir):
    preguntar("(() => { const caja = " + CAJA + "; return { dice: caja.querySelector('[role=status]').textContent, clave: caja.querySelector('[type=password]').value, quitar: !caja.querySelectorAll('button')[1].hidden,"
        "direccion: caja.querySelector('[type=text]').getClientRects().length > 0, modelos: caja.querySelector('select').getClientRects().length ? caja.querySelectorAll('option').length : 0, vista: document.body.dataset.vista }; })()",
        lambda dicho: (decir(paso=paso, **dicho), seguir()))
def pegar(clave, hasta, seguir):
    preguntar(f"(() => {{ const c = {CAJA}.querySelector('[type=password]'); c.value = '{clave}'; c.dispatchEvent(new Event('input', {{ bubbles: true }})); c.dispatchEvent(new KeyboardEvent('keydown', {{ key: 'Enter', bubbles: true, cancelable: true }})); return 1; }})()",
        lambda _: cuando_js(f"{DICE}.includes('{hasta}')", seguir))
def elegir():
    preguntar(f"(() => {{ const s = {CAJA}.querySelector('select'); s.value = 'gemini-9-pro'; s.dispatchEvent(new Event('change')); return 1; }})()", lambda _: cuando(lambda: gustos.cargar().modelo == "gemini-9-pro", quitar))
def quitar():
    pulsar("#llave .acciones button:last-child", lambda: cuando_js(f"{DICE}.includes('Falta')", lambda: mirar("quitada", otra)))
def otra():
    pulsar("[name=voz][value=compat]", lambda: cuando_js(f"{DICE}.includes('solo hace falta')", lambda: mirar("otra", ollama)))
def ollama():
    pulsar("[name=voz][value=ollama]", lambda: cuando_js(f"{CAJA}.hidden", lambda: (decir(clave=llaves.valor("gemini"), gustos=gustos.FICHERO.read_text().count("123")), programa.ventana.close())))
def gemini():
    mirar("sin clave", lambda: pegar("mala-123", "no te deja entrar", lambda: mirar("mala", lambda: pegar("buena-123", "funciona", lambda: mirar("buena", elegir)))))
cuando(abierta, lambda: pulsar("#ir-a-personalizar", lambda: cuando_js("document.querySelector('[name=dios]')", lambda: pulsar("[name=voz][value=gemini]", lambda: cuando_js(f"!{CAJA}.hidden", gemini)))))""")
        dichos, codigo = self.acabar(proceso)
        fin, vistos = dichos.pop(), {d.pop("paso"): d for d in dichos}
        self.assertEqual((codigo, fin), (0, {"clave": "", "gustos": 0}))
        self.assertEqual({paso: (d["quitar"], d["direccion"], d["modelos"], d["clave"], d["vista"]) for paso, d in vistos.items()},
                         {"sin clave": (False, False, 0, "", "personalizar"), "mala": (True, False, 0, "", "personalizar"), "buena": (True, False, 3, "", "personalizar"),
                          "quitada": (False, False, 0, "", "personalizar"), "otra": (False, True, 0, "", "personalizar")})
        self.assertIn("aistudio.google.com/apikey", vistos["sin clave"]["dice"])
        self.assertNotIn("123", json.dumps(vistos))

    def test_todo_cabe_en_su_sitio_tambien_con_zoom(self):
        (self.casa / "gustos.json").write_text('{"intro": false}')
        proceso = self.lanzar(self.GESTOS + """
def medir(zoom, seguir):
    programa.vista.set_zoom_level(zoom)
    GLib.timeout_add(400, lambda: preguntar('''(() => {
      const dentro = (x, caja) => { const a = x.getBoundingClientRect(), b = caja.getBoundingClientRect(); return a.width > 0 && a.left >= b.left - 1 && a.right <= b.right + 1 && a.bottom <= b.bottom + 1; };
      const tarjetas = [...document.querySelectorAll(".dios")], letras = tarjetas.flatMap((t) => [...t.querySelectorAll(".retrato *")].map((x) => dentro(x, t)));
      const caras = tarjetas.map((t) => Math.max(...[...t.querySelectorAll(".retrato *")].map((x) => x.getBoundingClientRect().right)) - t.getBoundingClientRect().left), ancho = tarjetas[0].getBoundingClientRect().width;
      return { caras: letras.length > 500 && letras.every(Boolean), llenan: Math.max(...caras) > ancho * 0.8, nombre: document.getElementById("cartela").clientWidth > 0, de_lado: document.documentElement.scrollWidth > innerWidth + 1 };
    })()''', lambda dicho: (decir(zoom=zoom, **dicho), seguir())) and False)
cuando(abierta, lambda: pulsar("#ir-a-personalizar", lambda: cuando_js("document.querySelectorAll('[name=dios]').length === 8", lambda: medir(1, lambda: medir(2.4, programa.ventana.close)))))""")
        self.assertEqual(self.acabar(proceso), ([{"zoom": z, "caras": True, "llenan": True, "nombre": z == 1, "de_lado": False} for z in (1, 2.4)], 0))

    def test_sin_los_retratos_se_abre_igual_pero_no_hay_que_elegir(self):
        proceso = self.lanzar(self.GESTOS + """
from ojodedios import arte
def perdido(cual): raise escaneo.ErrorUso("No están los retratos")
arte.retrato = perdido
cuando(abierta, lambda: preguntar("[document.getElementById('ir-a-personalizar').hidden, document.getElementById('averia').textContent, document.activeElement.id]", lambda r: (decir(r=r), programa.ventana.close())))""")
        self.assertEqual(self.acabar(proceso), ([{"r": [True, "No están los retratos.", "objetivo"]}], 0))

    SORDA = """
crear = ventana.Programa._crear_vista
def sorda(yo):  # encenderlo tarda cuatro segundos, según el reloj de la página
    vista = crear(yo)
    vista.get_user_content_manager().add_script(WebKit.UserScript.new("let de_mas = 0; const reloj = performance.now.bind(performance); performance.now = () => reloj() + de_mas;"
        "window.AudioContext = class { constructor() { de_mas += 4000; } createGain() { return { gain: {}, connect() {} }; } createBufferSource() { return { connect() {}, start() {} }; } createBuffer() {} close() { return Promise.resolve(); } };",
        WebKit.UserContentInjectedFrames.TOP_FRAME, WebKit.UserScriptInjectionTime.START, None, None))
    return vista
ventana.Programa._crear_vista = sorda
averia = "document.getElementById('averia').textContent"
cuando(lambda: abierta() and gustos.cargar().silencio == SE_GUARDA, lambda: cuando_js(averia + ".startsWith('El sonido')", lambda: preguntar(averia, lambda dicho: (decir(dicho=dicho), programa.ventana.close()))))"""

    def test_si_el_sonido_se_atasca_se_dice_y_se_deja_en_silencio(self):
        proceso = self.lanzar(self.GESTOS + "SE_GUARDA = True" + self.SORDA)
        self.assertEqual(self.acabar(proceso), ([{"dicho": "El sonido de este equipo no responde, así que lo dejo en silencio."}], 0))

    def test_si_encima_no_se_puede_guardar_se_dice_igual(self):
        proceso = self.lanzar(self.GESTOS + "SE_GUARDA, gustos.FICHERO = False, Path('/dev/null/gustos.json')" + self.SORDA)
        self.assertEqual(self.acabar(proceso), ([{"dicho": "El sonido de este equipo no responde, así que lo dejo en silencio."}], 0))


class Suena(EnPantallaAparte):
    """Con un altavoz de mentira, que cuenta los truenos y no tarda nada."""

    ALTAVOZ = """
crear = ventana.Programa._crear_vista
def con_altavoz(yo):
    vista = crear(yo)
    vista.get_user_content_manager().add_script(WebKit.UserScript.new("window.truenos = 0; const nudo = (mas) => ({ gain: { setTargetAtTime() {} }, connect() {}, stop() {}, ...mas });"
        "window.Worker = class { postMessage({ cual }) { this.onmessage({ data: { cual, izquierda: [0], derecha: [0] } }); } terminate() {} };"
        "window.AudioContext = class { state = 'running'; currentTime = 0; sampleRate = 48000; createGain() { return nudo(); } createBuffer(canales) { return { canales, copyToChannel() {} }; }"
        " createBufferSource() { return nudo({ start() { if (this.buffer.canales === 2) truenos++; } }); } resume() { return Promise.resolve(); } suspend() { return Promise.resolve(); } };",
        WebKit.UserContentInjectedFrames.TOP_FRAME, WebKit.UserScriptInjectionTime.START, None, None))
    return vista
ventana.Programa._crear_vista = con_altavoz
def contar(seguir):  # y vuelve a empezar la cuenta
    preguntar("[truenos, truenos = 0][0]", lambda van: (decir(van=van), seguir()))
"""

    def truenos(self, gustos: dict, guion: str) -> list[int]:
        (self.casa / "gustos.json").write_text(json.dumps({"intro": False} | gustos))
        salidas, codigo = self.acabar(self.lanzar(Personalizar.GESTOS + self.ALTAVOZ + guion))
        self.assertEqual(codigo, 0, salidas)
        return [salida["van"] for salida in salidas]

    def test_uno_al_cambiar_de_dios_salvo_que_no_se_quieran(self):
        """Tiene que haber uno a quien echar, y el golpe no cae hasta que el nuevo está esculpido: lo que tarde el primero dice cuánto hay que esperar al otro."""
        self.assertEqual(self.truenos({}, """
CARA = '''(() => { const lienzo = document.getElementById("ojo"), sitio = document.getElementById("escena").getBoundingClientRect(), k = lienzo.width / lienzo.clientWidth;
    const puntos = lienzo.getContext("2d").getImageData((sitio.x + sitio.width / 2 - 40) * k, (sitio.y + sitio.height / 2 - 40) * k, 80 * k, 80 * k).data;
    return puntos.filter((v, i) => i % 4 < 3 && v > 90).length > 200; })()'''
def primero():
    desde = time.monotonic()
    def ya():
        tarda = round(1000 * (time.monotonic() - desde))
        GLib.timeout_add(tarda, lambda: contar(lambda: otro(3 * tarda)) and False)
    pulsar("[name=dios][value=hades]", lambda: cuando_js("truenos", ya))
def otro(espera):
    pulsar("[name=truenos]", lambda: pulsar("[name=dios][value=odin]", lambda: GLib.timeout_add(espera, lambda: contar(programa.ventana.close) and False)))
cuando(abierta, lambda: pulsar("#ir-a-personalizar", lambda: cuando_js("document.querySelector('[name=dios]') && " + CARA, lambda: contar(primero))))"""), [0, 1, 0])

    def test_y_uno_con_cada_hallazgo_solo_si_se_quiere(self):
        for gustos, van in (({}, 0), ({"avisos": True, "truenos": False}, 1)):
            with self.subTest(gustos):
                self.assertEqual(self.truenos(gustos, """
import threading
from ojodedios.modelo import Hallazgo
mirando = threading.Event()
def encontrar(ctx):
    mirando.wait(8)  # los que ya están al empezar a mirar no avisan
    ctx.hallazgo(Hallazgo("t", "Uno", "alta", "confirmada", "127.0.0.1", url="http://127.0.0.1/"))
    return "listo"
escaneo.FASES[:] = [Fase("a", "Corta", encontrar)]
def mirar():
    mirando.set()
    cuando_js("document.querySelector('#lista-hallazgos li')", lambda: contar(programa.ventana.close))
cuando(abierta, lambda: preguntar("(() => { objetivo.value = '127.0.0.1'; document.querySelector('[name=permiso][value=mio]').click(); escanear.click(); return 1; })()",
    lambda _: cuando_js("document.querySelector('#fases li')", mirar)))"""), [van])

    def test_un_fallo_critico_suena_y_lo_firma_el_dios(self):
        """Una sola vez, aunque también se quieran avisos. El nombre del fallo entra como texto, y al irse a otra parte no se queda ahí."""
        for gustos, gravedad, van in (({"avisos": True}, "critica", 1), ({"truenos": False}, "critica", 0), ({}, "alta", 0)):
            with self.subTest(gustos, gravedad=gravedad):
                (self.casa / "gustos.json").write_text(json.dumps({"intro": False, "voz": "nada", "dios": "kratos"} | gustos))
                salidas, codigo = self.acabar(self.lanzar(Personalizar.GESTOS + self.ALTAVOZ + f"GRAVEDAD = {gravedad!r}" + """
import threading
from ojodedios.modelo import Hallazgo
mirando = threading.Event()
def encontrar(ctx):
    mirando.wait(8)
    ctx.hallazgo(Hallazgo("t", "<b>Uno</b>", GRAVEDAD, "confirmada", "127.0.0.1", url="http://127.0.0.1/"))
    ctx.cancelado.wait(1)
    return "listo"
escaneo.FASES[:] = [Fase("a", "Corta", encontrar)]
CARTELA = "[getComputedStyle(cartela).display !== 'none' && cartela.innerText, cartela.querySelectorAll('b').length]"
def mirar():
    mirando.set()
    cuando_js("document.querySelector('#lista-hallazgos li')", lambda: preguntar(CARTELA, lambda r: (decir(cartela=r), contar(salir))))
def salir():
    cuando_js("!document.getElementById('ver-informe').hidden", lambda: pulsar("#otro", lambda: preguntar(CARTELA, lambda r: (decir(cartela=r), programa.ventana.close()))))
cuando(abierta, lambda: preguntar("(() => { objetivo.value = '127.0.0.1'; document.querySelector('[name=permiso][value=mio]').click(); escanear.click(); return 1; })()",
    lambda _: cuando_js("document.querySelector('#fases li')", mirar)))"""))
                firma = "Kratos\n<b>Uno</b>" if gravedad == "critica" else False
                self.assertEqual((salidas, codigo), ([{"cartela": [firma, 1]}, {"van": van}, {"cartela": [False, 1]}], 0))


class Entrada(EnPantallaAparte):
    def test_sale_al_abrir_y_una_tecla_la_corta(self):
        """Mientras dura, el dibujo ocupa la ventana entera y ya se puede escribir. Al recargar la página no vuelve a salir."""
        proceso = self.lanzar("""
con_prisa()
def contar(paso, seguir, **mas):
    preguntar('''(() => {
      const lienzo = document.getElementById("ojo"), igual = (a, b) => Math.abs(a - b) < 2;
      return { entera: igual(lienzo.clientWidth, innerWidth), suya: igual(lienzo.clientWidth, document.getElementById("escena").clientWidth),
        se_ve: getComputedStyle(document.querySelector("main")).opacity === "1", escribe: document.activeElement.id, saluda: document.getElementById("arranque").children.length > 0 };
    })()''', lambda dicho: (decir(paso=paso, **dicho, **mas), seguir()))
def recargar():
    inicios.clear()
    programa.vista.reload()
    cuando(abierta, lambda: contar("otra vez", programa.ventana.close))
def forja(seguir):
    preguntar("window.forja", lambda dicho: (decir(forja=dicho), seguir()))
def cortar():
    desde = time.monotonic()
    preguntar('''Boolean(new MutationObserver(() => { window.forja = [...document.querySelectorAll("#cabecera, #pedido > *")].filter((x) => x.getClientRects().length).every((x) => x.getAnimations().some((a) => a.animationName === "forjar" && a.currentTime < 500)); }).observe(document.body, { attributeFilter: ["data-lista"] }))''', bool)
    preguntar("document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: '1', bubbles: true }))", bool)
    cuando_js("!('entrada' in document.body.dataset)", lambda: contar("cortada", lambda: forja(recargar), pronto=time.monotonic() - desde < 2.5))  # sola tardaría cuatro
cuando(abierta, lambda: cuando_js("document.getElementById('arranque').children.length", lambda: contar("entrada", cortar)))""")
        dentro = {"escribe": "objetivo", "entera": True, "suya": False, "se_ve": False, "saluda": True}
        en_su_sitio = {"escribe": "objetivo", "entera": False, "suya": True, "se_ve": True}
        self.assertEqual(self.acabar(proceso), ([{"paso": "entrada"} | dentro, {"paso": "cortada", "saluda": True, "pronto": True} | en_su_sitio, {"forja": True}, {"paso": "otra vez", "saluda": False} | en_su_sitio], 0))


class Pagina(EnPantallaAparte):
    def test_un_enlace_pulsado_se_abre_en_el_navegador_y_la_ventana_no_se_mueve(self):
        proceso = self.lanzar("""
fuera = []
ventana.abrir_fuera = fuera.append
def ir(codigo):
    programa.vista.evaluate_javascript(codigo, -1, None, None, None, None)  # para WebKit cuenta como un clic
def acabar():
    decir(dentro=programa.vista.get_uri().startswith(f"http://{programa.servidor.sitio}/"), fuera=fuera)
    programa.ventana.close()
def pulsar():
    decir(sin_pulsar=list(fuera))
    ir("location.href = 'file:///etc/passwd'")
    ir("const enlace = document.createElement('a'); Object.assign(enlace, { href: 'http://127.0.0.2:9/pulsado', target: '_blank', rel: 'noopener' }); document.body.append(enlace); enlace.click()")
    cuando(lambda: fuera, acabar)
def intentar():
    solo = "addEventListener('load', () => { location.href = 'http://127.0.0.2:9/solo'; setTimeout(() => { document.title = 'Intentado'; }, 200); })"
    programa.vista.get_user_content_manager().add_script(WebKit.UserScript.new(solo, WebKit.UserContentInjectedFrames.TOP_FRAME, WebKit.UserScriptInjectionTime.END, None, None))
    programa.vista.reload()
    cuando(lambda: programa.vista.get_title() == "Intentado", pulsar)
cuando(abierta, intentar)""")
        self.assertEqual(self.acabar(proceso), ([{"sin_pulsar": []}, {"dentro": True, "fuera": ["http://127.0.0.2:9/pulsado"]}], 0))

    def test_dos_preguntas_que_se_cruzan_no_repiten_los_hallazgos(self):
        proceso = self.lanzar("""
from ojodedios.modelo import Hallazgo
avance = Servidor.LEER["avance"]
def despacio(*a):
    time.sleep(0.3)  # así, al empezar el escaneo, la de antes sigue en el aire
    return avance(*a)
Servidor.LEER["avance"] = despacio
def encontrar(ctx):
    for n, severidad in enumerate(("media", "alta", "baja")):
        ctx.hallazgo(Hallazgo("t", str(n), severidad, "confirmada", "127.0.0.1", url=f"http://127.0.0.1/{n}"))
    ctx.cancelado.wait(1)
    return "listo"
escaneo.FASES[:] = [Fase("a", "Corta", encontrar)]
def mirar():
    preguntar("[...document.querySelectorAll('#lista-hallazgos li')].map((fila) => fila.dataset.sev)", lambda vistos: (decir(vistos=vistos), programa.ventana.close()))
cuando(abierta, lambda: preguntar("(() => { objetivo.value = '127.0.0.1'; document.querySelector('[name=permiso][value=mio]').click(); escanear.click(); return 1; })()",
    lambda _: cuando_js("!document.getElementById('ver-informe').hidden", lambda: GLib.timeout_add(500, lambda: mirar() and False))))""")
        self.assertEqual(self.acabar(proceso), ([{"vistos": ["alta", "media", "baja"]}], 0))

    def test_los_titulares_llevan_su_letra(self):
        """La abre WebKit, que es quien tiene que entenderla: si algo del fichero no le gusta, la pasa por alto sin decir nada."""
        proceso = self.lanzar("""
anchos = '''(() => {
  const pincel = document.createElement("canvas").getContext("2d"), mide = (texto) => pincel.measureText(texto).width;
  pincel.font = "700 100px Lapidaria";
  return { cargada: [...document.fonts].map((f) => [f.family, f.status]), titulo: getComputedStyle(document.querySelector("h1")).fontFamily.split(",")[0], se_acercan: mide("AV") < mide("A") + mide("V") - 5 }; })()'''
cuando(abierta, lambda: cuando_js("[...document.fonts].some((f) => f.status !== 'unloaded' && f.status !== 'loading')", lambda: preguntar(anchos, lambda r: (decir(**r), programa.ventana.close()))))""")
        self.assertEqual(self.acabar(proceso), ([{"cargada": [["Lapidaria", "loaded"]], "titulo": "Lapidaria", "se_acercan": True}], 0))

    def test_el_informe_copia_la_orden_tal_cual(self):
        """Lo que se pega en una terminal: ni una letra de más, ni un salto de línea que la lance sola."""
        proceso = self.lanzar("""
def leido(portapapeles, resultado):
    decir(orden=portapapeles.read_text_finish(resultado))
    programa.ventana.close()
def copiar():
    programa.vista.evaluate_javascript("document.querySelector('.copiar').click(); document.title = document.querySelector('.copiar').textContent", -1, None, None, None, None)
    cuando(lambda: programa.vista.get_title() == "Copiado", lambda: programa.ventana.get_clipboard().read_text_async(None, leido))
def informe():
    programa.vista.load_uri(f"http://{programa.servidor.sitio}" + programa.servidor.direccion_informe(programa.trabajo.avance()["id"]))
    cuando(lambda: "informe" in programa.vista.get_uri() and not programa.vista.is_loading(), copiar)
cuando(abierta, lambda: escaneando(lambda: (programa.trabajo.parar(), cuando(lambda: not programa.trabajo.en_marcha, informe))))""")
        (dicho,), codigo = self.acabar(proceso)
        carpeta, = (self.casa / "resultados").glob("*/*")
        self.assertEqual((shlex.split(dicho["orden"])[1:], dicho["orden"].strip(), codigo), (["continuar", str(carpeta)], dicho["orden"], 0))

    def test_cuando_aparece_un_fallo_le_cae_un_rayo(self):
        """Con una sola fase en marcha y un fallo azul, lo único amarillo lejos de la corona es el rayo."""
        proceso = self.lanzar("""
import threading
from ojodedios.modelo import Hallazgo
encontrar = threading.Event()
def larga(ctx):
    encontrar.wait(20)
    ctx.hallazgo(Hallazgo("t", "Un fallo", "baja", "confirmada", "127.0.0.1"))
    ctx.cancelado.wait(20)
    raise Cancelado
def vigilar():
    programa.vista.evaluate_javascript('''
const { prototype } = CanvasRenderingContext2D, pintar = prototype.putImageData;
prototype.putImageData = function (imagen, ...donde) {
  const { width, height, data } = imagen, lejos = Math.min(width, height) * 0.455;
  if (data.some((rojo, i) => i % 4 === 0 && rojo > 110 && data[i + 2] < rojo / 2 && Math.hypot((i >> 2) % width - width / 2, (i >> 2) / width - height / 2) > lejos)) document.body.dataset.rayo = "";
  pintar.call(this, imagen, ...donde);
};''', -1, None, None, None, None)
    GLib.timeout_add(500, lambda: preguntar("'rayo' in document.body.dataset", aparecer))
def aparecer(antes):
    decir(antes=antes)
    encontrar.set()
    cuando_js("'rayo' in document.body.dataset", lambda: (decir(rayo=True), programa.salir()))
def en_marcha():  # al abrirse también caen rayos, y el halo se dibuja con un filo dorado
    cuando_js("!('entrada' in document.body.dataset) && document.title.startsWith('Escaneando')", lambda: GLib.timeout_add(1000, vigilar))
con_prisa()
cuando(abierta, lambda: escaneando(en_marcha))""")
        self.assertEqual(self.acabar(proceso), ([{"antes": False}, {"rayo": True}], 0))

    def test_las_teclas_que_cuenta_la_guia(self):
        proceso = self.lanzar("""
def zoom(orden):
    programa.activate_action(orden)
    return round(programa.vista.get_zoom_level(), 2)
def probar():
    decir(teclas=[programa.get_actions_for_accel(t) for t in ("<Control>plus", "<Control>minus", "F11", "<Control>q")], zoom=[zoom(o) for o in ("acercar", "natural", "alejar")])
    for _ in range(20):
        zoom("alejar")
    decir(minimo=zoom("alejar"))
    programa.activate_action("cerrar")
cuando(abierta, probar)""")
        self.assertEqual(self.acabar(proceso), ([{"teclas": [["app.acercar"], ["app.alejar"], ["app.completa"], ["app.cerrar"]], "zoom": [1.1, 1, 0.91]}, {"minimo": 0.5}], 0))

    def test_si_se_cae_quien_dibuja_vuelve_a_salir(self):
        proceso = self.lanzar("""
def tirar():
    inicios.clear()
    programa.vista.terminate_web_process()
    cuando(abierta, lambda: (decir(vuelve=True), programa.ventana.close()))
cuando(abierta, tirar)""")
        self.assertEqual(self.acabar(proceso), ([{"vuelve": True}], 0))


if __name__ == "__main__":
    unittest.main()
