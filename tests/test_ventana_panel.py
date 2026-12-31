"""Lo que se pide y lo que se hace después, en la ventana de verdad y en una pantalla que no se ve."""

import json
import unittest

from tests import test_ventana

# Una cosa detrás de otra. «?…» espera a que se cumpla, un texto se ejecuta, una pareja enseña lo que vale, y lo demás se llama.
PASOS = test_ventana.Personalizar.GESTOS + """
import threading
from ojodedios import hosts, programas, vigilar
from ojodedios.modelo import Hallazgo
def pasos(*lista):
    lista = list(lista)
    def otro(*_):
        if not lista:
            return programa.ventana.close()
        que = lista.pop(0)
        if callable(que):
            que()
            otro()
        elif isinstance(que, tuple):
            preguntar(que[1], lambda ve: (decir(paso=que[0], ve=ve), otro()))
        elif que.startswith("?"):
            cuando_js(que[1:], otro)
        else:
            preguntar(f"(() => {{ {que}; return 1; }})()", otro)
    cuando(abierta, otro)
def corta(ctx):
    ctx.hallazgo(Hallazgo("env-expuesto", "<b>Fichero .env</b>", "critica", "confirmada", "127.0.0.1", url="http://127.0.0.1/.env", evidencia="DB_PASSWORD"))
    ctx.hallazgo(Hallazgo("cabecera", "Falta una cabecera", "baja", "confirmada", "127.0.0.1", url="http://127.0.0.1/"))
    return "listo"
escaneo.FASES[:] = [Fase("a", "Corta", corta)]
DE = "const de = (id) => document.getElementById(id), nombre = (n) => document.querySelector(`[name=${n}]`), valor = (n, v) => document.querySelector(`[name=${n}][value=${v}]`);"
MIO = "objetivo.value = '127.0.0.1'; document.querySelector('[name=permiso][value=mio]').click()"
ESCANEAR = "document.getElementById('escanear').click()"
ACABADO = "?!document.getElementById('ver-informe').hidden"
AVERIA = ("averia", "document.getElementById('averia').textContent")
"""


class EnVentana(test_ventana.EnPantallaAparte):
    def ver(self, guion: str) -> dict:
        (self.casa / "gustos.json").write_text(json.dumps({"intro": False, "silencio": True, "voz": "nada"}))
        salidas, codigo = self.acabar(self.lanzar(PASOS + guion))
        self.assertEqual(codigo, 0, salidas)
        vistas = {s["paso"]: s["ve"] for s in salidas}
        self.assertEqual(vistas.pop("averia", ""), "")
        return vistas


class EnTresDimensiones(EnVentana):
    """Los dioses renderizados son una malla que gira y habla. Si se cae quien la dibuja, queda su retrato: nunca un hueco."""
    ESTUDIO = """
ESTUDIO = '''(() => {
  if (window.estudio) return;
  const abrir = HTMLCanvasElement.prototype.getContext, lienzo = document.createElement("canvas"), motores = [];
  HTMLCanvasElement.prototype.getContext = function (...que) { const c = abrir.apply(this, que); if (que[0] === "webgl" && c) motores.push(c); return c; };
  lienzo.width = lienzo.height = 400;
  const x = lienzo.getContext("2d", { willReadFrequently: true }), render = Render.crear();
  const tinte = Object.fromEntries(["brasa", "fantasma", "iris", "oro", "relampago", "sombra", "tinta", "tormenta"].map((c) => [c, [120, 160, 220]]));
  const foto = (escena) => {
    render.pintar(lienzo, x, { lugar: { c: 200, f: 200, radio: 150 }, escultura: "zeus", tiempo: 0, ...escena }, tinte, 1, 1, true, 0);
    return x.getImageData(0, 0, 400, 400).data;
  };
  const cambian = (una, otra) => { const a = foto(una), b = foto(otra); let n = 0; for (let i = 0; i < a.length; i += 4) n += Math.abs(a[i] - b[i]) > 12; return n; };
  window.estudio = { motores, cambian, se_ve: () => cambian({ giro: -0.4 }, { giro: 0.4 }) > 4000 }; // lo de detrás no gira con él
})()'''
"""

    def test_el_dios_abre_la_boca_al_hablar(self):
        v = self.ver(self.ESTUDIO + """
pasos(ESTUDIO, "?estudio.se_ve()", ("motores", "estudio.motores.length"), ("boca", "estudio.cambian({ habla: 0 }, { habla: 1 })"), AVERIA)""")
        self.assertEqual(v["motores"], 1)
        self.assertGreater(v["boca"], 100)

    def test_si_se_cae_quien_lo_dibuja_el_dios_no_desaparece(self):
        v = self.ver(self.ESTUDIO + """
pasos(ESTUDIO, "?estudio.se_ve()", "estudio.motores[0].getExtension('WEBGL_lose_context').loseContext()", "?estudio.motores[0].isContextLost()",
      ("sigue", "estudio.se_ve()"), ("boca", "estudio.cambian({ habla: 0 }, { habla: 1 })"), ("motores", "estudio.motores.length"), AVERIA)""")
        self.assertTrue(v["sigue"])
        self.assertGreater(v["boca"], 100)
        self.assertEqual(v["motores"], 2)


class Pedir(EnVentana):
    CASILLAS = """(() => { %s return Object.fromEntries(["puertos", "formularios", "tocar", "entrar"].map((n) => [n, (nombre(n).checked ? "x" : "") + (nombre(n).disabled ? "no" : "")])); })()"""

    def test_las_casillas_solo_dejan_lo_que_se_puede(self):
        v = self.ver("""
CASILLAS = '''""" + self.CASILLAS + """''' % DE
def elige(campo, cual): return f"document.querySelector('[name={campo}][value={cual}]').click()"
pasos(("al empezar", CASILLAS), elige("permiso", "mio"), "document.querySelector('[name=tocar]').click(); document.querySelector('[name=formularios]').click()", ("mio", CASILLAS),
      elige("permiso", "recompensas"), ("recompensas", CASILLAS), elige("permiso", "laboratorio"), ("laboratorio", CASILLAS), elige("modo", "pasivo"), ("pasivo", CASILLAS),
      elige("modo", "normal"), elige("permiso", "mio"), ("mio otra vez", CASILLAS), AVERIA)""")
        self.assertEqual(v, {
            "al empezar": {"puertos": "", "formularios": "", "tocar": "no", "entrar": ""}, "mio": {"puertos": "", "formularios": "x", "tocar": "x", "entrar": ""},
            "recompensas": {"puertos": "", "formularios": "x", "tocar": "no", "entrar": ""}, "laboratorio": {"puertos": "xno", "formularios": "x", "tocar": "x", "entrar": ""},
            "pasivo": {"puertos": "no", "formularios": "no", "tocar": "no", "entrar": "no"}, "mio otra vez": {"puertos": "", "formularios": "x", "tocar": "x", "entrar": ""}})

    def test_un_perfil_rellena_lo_suyo_pero_no_dice_por_ti_que_puedes_mirarlo(self):
        v = self.ver("""
QUEDA = "[document.querySelector('[name=permiso]:checked')?.value ?? '', document.querySelector('[name=modo]:checked').value, ritmo.value || 'de serie, ' + ritmo.placeholder]"
def perfil(cual): return f"document.querySelector('[data-perfil={cual}]').click()"
pasos(perfil("rapido"), ("rapido", QUEDA), perfil("laboratorio"), ("laboratorio", QUEDA), perfil("rapido"), ("rapido en un laboratorio", QUEDA),
      perfil("recompensas"), ("recompensas", QUEDA), perfil("auditoria"), ("auditoria", QUEDA), perfil("laboratorio"), ("y vuelta", QUEDA), AVERIA)""")
        self.assertEqual(v, {
            "rapido": ["", "normal", "de serie, 10"], "laboratorio": ["laboratorio", "normal", "de serie, 150"], "rapido en un laboratorio": ["laboratorio", "normal", "de serie, 150"],
            "recompensas": ["recompensas", "normal", "5"], "auditoria": ["encargo", "profundo", "8"], "y vuelta": ["laboratorio", "normal", "de serie, 150"]})

    def test_lo_marcado_y_la_cuenta_llegan_al_escaneo_y_la_clave_no_se_queda(self):
        v = self.ver("""
def mirar(ctx):
    o = ctx.opciones
    decir(paso="llega", ve=[o.puertos, o.formularios, o.tocar, [[c.sitio, c.usuario, c.clave, c.pegado] for c in ctx.cuentas]])
    return "listo"
escaneo.FASES[:] = [Fase("a", "Mira", mirar)]
pasos(MIO, "document.querySelector('[name=puertos]').click(); document.querySelector('[name=entrar]').click()", ("una", "document.querySelectorAll('#lista-cuentas li').length"),
      "document.getElementById('otra-cuenta').click()", ESCANEAR, "?document.getElementById('error-cuentas').textContent",
      ("falta", "[document.getElementById('error-cuentas').textContent, document.getElementById('mas').open]"),
      "const [a, b] = document.querySelectorAll('#lista-cuentas li'), pon = (li, ...v) => li.querySelectorAll('input').forEach((c, i) => { c.value = v[i]; }); pon(a, 'http://127.0.0.1/entrar', 'ana', ' cla ve ', ''); pon(b, 'http://127.0.0.1', '', '', 's=1')",
      ("tapadas", "[...document.querySelectorAll('#lista-cuentas li:first-child input')].map((c) => c.type)"), ESCANEAR, ACABADO,
      ("queda", "[document.querySelectorAll('#lista-cuentas input').length, document.querySelector('[name=entrar]').checked]"), AVERIA)""")
        self.assertEqual(v["una"], 1)
        self.assertEqual(v["falta"], ["Di por dónde se entra: la dirección de la página donde se pone la clave.", True])
        self.assertEqual(v["tapadas"], ["text", "text", "password", "password"])
        self.assertEqual(v["llega"], ["todos", False, False, [["http://127.0.0.1/entrar", "ana", " cla ve ", ""], ["http://127.0.0.1", "", "", "s=1"]]])
        self.assertEqual(v["queda"], [0, False])

    def test_traer_los_objetivos_de_un_programa_y_leer_lo_que_pide(self):
        v = self.ver("""
programas.traer = lambda pedido: programas.Programa("Acme", pedido, "@ritmo: 4\\nacme.com\\n*.acme.com\\n!pagos.acme.com\\n", avisos=["<b>Pide</b> una cabecera."], por_leer=["Nada de pagos"], dentro=2, fuera=1)
def mirar(ctx):
    decir(paso="llega", ve=[ctx.estado.programa, ctx.opciones.ritmo, [r.texto for r in ctx.alcance.incluye], [r.texto for r in ctx.alcance.excluye], ctx.alcance.autorizacion])
    return "listo"
escaneo.FASES[:] = [Fase("a", "Mira", mirar)]
TODO = "(() => { " + DE + " return [objetivo.value, nombre('evitar').value, nombre('ritmo').value, nombre('nombre').value, de('traido').innerText.replace(/\\\\s+/g, ' ').trim(), de('traido').querySelectorAll('b').length]; })()"
pasos(("sin elegir", "document.getElementById('traer').offsetParent === null"), "document.querySelector('[name=permiso][value=recompensas]').click(); detalle.value = 'https://hackerone.com/acme'",
      "document.getElementById('traer').click()", "?objetivo.value", ("traido", TODO), "?document.getElementById('explica').textContent.includes('acme')", ESCANEAR, "?document.getElementById('error-leido').textContent",
      ("sin leer", "document.getElementById('error-leido').textContent"), "document.querySelector('#traido [type=checkbox]').click()", ESCANEAR, ACABADO, AVERIA)""")
        self.assertTrue(v["sin elegir"])
        self.assertEqual(v["traido"][:4], ["acme.com *.acme.com", "pagos.acme.com", "4", "Acme"])
        self.assertIn("Acme: 2 dentro y 1 fuera.", v["traido"][4])
        self.assertIn("<b>Pide</b> una cabecera.", v["traido"][4])
        self.assertIn("Nada de pagos", v["traido"][4])
        self.assertEqual(v["traido"][5], 0)
        self.assertRegex(v["sin leer"], "marca")
        self.assertEqual(v["llega"], ["Acme", 4, ["acme.com", "*.acme.com"], ["pagos.acme.com"], "https://hackerone.com/acme"])


class Cola(EnVentana):
    def test_se_ponen_detras_se_quitan_y_despues_de_parar_se_sigue(self):
        v = self.ver("""
seguir = threading.Event()
def espera(ctx):
    while not seguir.wait(0.01):
        if ctx.cancelado.is_set():
            raise Cancelado
    return "listo"
escaneo.FASES[:] = [Fase("a", "Espera", espera)]
COLA = "[...document.querySelectorAll('#lista-cola li')].map((li) => li.querySelector('b').textContent)"
def otro(nombre):
    return ["document.getElementById('otro').click()", "?document.body.dataset.vista === 'inicio'", f"document.querySelector('[name=nombre]').value = '{nombre}'"]
pasos(MIO, "document.querySelector('[name=nombre]').value = 'Uno'", ("boton", "document.getElementById('escanear').textContent"), ESCANEAR, "?document.getElementById('titulo-vivo').textContent === 'Uno'",
      *otro("Dos"), ("boton con uno", "document.getElementById('escanear').textContent"), ESCANEAR, "?" + COLA + ".length === 1", *otro("Tres"), ESCANEAR, "?" + COLA + ".length === 2",
      ("cola", COLA), ("vista", "document.body.dataset.vista"), "document.querySelector('#lista-cola button').click()", "?" + COLA + ".length === 1", ("sin dos", COLA),
      "document.getElementById('parar').click()", "?!document.getElementById('seguir-cola').hidden", ("parado", "document.getElementById('titulo-vivo').textContent"),
      "document.getElementById('seguir-cola').click()", "?document.getElementById('titulo-vivo').textContent === 'Tres'", ("vacia", "document.getElementById('cola').hidden"), seguir.set, ACABADO, AVERIA)""")
        self.assertEqual(v, {"boton": "Escanear", "boton con uno": "Poner en la cola", "cola": ["Dos", "Tres"], "vista": "vivo", "sin dos": ["Tres"], "parado": "Uno", "vacia": True})


    def test_el_que_ya_ha_acabado_se_ve_y_se_abre_su_informe(self):
        v = self.ver("""
seguir = threading.Event()
def espera(ctx):
    if ctx.estado.programa == "Dos":
        seguir.wait(20)
    else:
        time.sleep(0.5)
    return corta(ctx)
escaneo.FASES[:] = [Fase("a", "Espera", espera)]
HECHOS = "[...document.querySelectorAll('#lista-acabados li')].map((li) => [li.querySelector('b').textContent, li.querySelector('small').textContent])"
pasos(MIO, "document.querySelector('[name=nombre]').value = 'Uno'", ESCANEAR, "?document.getElementById('titulo-vivo').textContent === 'Uno'", ("antes", "document.getElementById('acabados').hidden"),
      "document.getElementById('otro').click()", "?document.body.dataset.vista === 'inicio'", "document.querySelector('[name=nombre]').value = 'Dos'", ESCANEAR, "?document.getElementById('titulo-vivo').textContent === 'Dos'",
      "?!document.getElementById('acabados').hidden", ("hechos", HECHOS), "document.querySelector('#lista-acabados button').click()", "?document.body.dataset.vista === 'informe'",
      ("informe", "document.getElementById('titulo-informe').textContent"), "document.getElementById('volver').click()", "?document.body.dataset.vista === 'vivo'", seguir.set, ACABADO, AVERIA)""")
        self.assertEqual(v, {"antes": True, "hechos": [["Uno", "1 crítica y 1 baja."]], "informe": "Uno"})


class Repasar(EnVentana):
    ABRIR = """MIO, ESCANEAR, ACABADO, "document.getElementById('ver-informe').click()", "?document.body.dataset.vista === 'informe'", "document.getElementById('repasar').click()","""

    def test_marcar_escribir_una_nota_y_copiar_el_reporte(self):
        v = self.ver("""
FILAS = "[...document.querySelectorAll('#apartado li')].map((li) => [li.dataset.estado, li.querySelector('b').textContent, li.querySelectorAll('b b').length])"
def guardado(): return next(iter(json.loads(f.read_text()).values() for f in Path(sys.argv[1]).glob("*/marcas.json")), {})
pasos(""" + self.ABRIR + """ "?" + FILAS + ".length === 2", ("lista", FILAS), ("al lado", "(() => { const [a, b] = ['pagina', 'panel'].map((id) => document.getElementById(id).getBoundingClientRect()); return a.right <= b.left + 1 && a.width > 300 && b.width > 300; })()"),
      "document.querySelector('#apartado details').open = true", "document.querySelector('#apartado [value=falso]').click()", "?document.querySelector('#apartado li').dataset.estado === 'falso'",
      "const nota = document.querySelector('#apartado li input[type=text]'); nota.value = 'de ejemplo'; nota.dispatchEvent(new Event('change', { bubbles: true }))", "?document.getElementById('apartado').textContent.includes('1 por mirar')",
      "document.querySelectorAll('#apartado .reportar button')[1].click()", "?document.querySelector('#apartado pre').textContent.includes('Steps to reproduce') || document.querySelector('#apartado pre').textContent.includes('Severity')",
      ("cuenta", "document.querySelector('#apartado p').textContent"), "window.marco = document.getElementById('pagina')", "document.getElementById('repasar').click()",
      ("cerrado", "[document.getElementById('panel').hidden, document.getElementById('pagina') !== window.marco, document.getElementById('repasar').getAttribute('aria-expanded')]"),
      lambda: decir(paso="guardado", ve=[[m["estado"], m["nota"]] for m in guardado()]), AVERIA)""")
        self.assertEqual(v["lista"], [["", "<b>Fichero .env</b>", 0], ["", "Falta una cabecera", 0]])
        self.assertTrue(v["al lado"])
        self.assertEqual(v["cuenta"], "1 por mirar y 1 falso.")
        self.assertEqual(v["cerrado"], [True, True, "false"])
        self.assertEqual(v["guardado"], [["falso", "de ejemplo"]])

    def test_dice_si_es_seguro_si_se_paga_y_a_quien_se_avisa(self):
        v = self.ver("""
from ojodedios.informe import texto
texto.es_privada = lambda ip: False
def avisa(ctx):
    ctx.estado.webs["http://127.0.0.1"] = {"host": "127.0.0.1", "puerto": 80, "esquema": "http", "inicio": "http://127.0.0.1/", "estado": 200, "redirige": "", "igual_que": "", "titulo": "", "tecnologias": {}, "ip": "127.0.0.1",
                                           "cdn": [], "cortafuegos": [], "favicon": None, "avisar": {"contacto": ["seguridad@acme.com"], "reglas": "https://acme.com/reglas", "caduca": ""}}
    ctx.hallazgo(Hallazgo("inyeccion-sql", "Inyección SQL", "critica", "confirmada", "http://127.0.0.1", url="http://127.0.0.1/x"))
    return "listo"
escaneo.FASES[:] = [Fase("a", "Corta", avisa)]
pasos(DE + MIO, ESCANEAR, ACABADO, "document.getElementById('ver-informe').click()", "document.getElementById('repasar').click()", "?document.querySelector('.fallos summary')", "document.querySelector('.fallos summary').click()",
      ("sobre", "document.querySelector('.fallos details p').textContent"), "document.querySelector('.fallos .reportar button').click()", "?!document.querySelector('.fallos pre').hidden",
      ("avisar", "document.querySelector('.fallos .avisar').textContent"), AVERIA)""")
        self.assertRegex(v["sobre"], r"^Confirmado\. .*Suele pagarse\. .*Su número es [0-9a-f]{6}\.$")
        self.assertIn("seguridad@acme.com", v["avisar"])
        self.assertIn("https://acme.com/reglas", v["avisar"])

    def test_que_ha_cambiado_y_las_flechas_cambian_de_apartado(self):
        v = self.ver("""
def nuevo():
    antes = escaneo.FASES[0].ejecutar
    escaneo.FASES[:] = [Fase("a", "Corta", lambda ctx: ctx.hallazgo(Hallazgo("x", "Otro nuevo", "alta", "confirmada", "127.0.0.1", url="http://127.0.0.1/n")) or antes(ctx))]
pasos(MIO, ESCANEAR, ACABADO, nuevo, "document.getElementById('repetir').click()", "?document.getElementById('lista-hallazgos').textContent.includes('Otro nuevo')", ACABADO, "document.getElementById('ver-informe').click()",
      "?document.body.dataset.vista === 'informe'", "document.getElementById('repasar').click()", "?document.querySelectorAll('#apartado li').length === 3",
      "document.querySelector('[role=tab][aria-selected=true]').dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }))", "?document.querySelector('#apartado h3')",
      ("cambios", "[document.querySelector('[role=tab][aria-selected=true]').textContent, document.querySelector('#apartado h3').textContent, document.querySelector('#apartado li b').textContent, document.querySelectorAll('#apartado option').length, document.activeElement.textContent]"), AVERIA)""")
        self.assertEqual(v["cambios"], ["Cambios", "Nuevo", "Otro nuevo", 1, "Cambios"])

    def test_ir_a_un_fallo_lo_abre_en_el_informe(self):
        """El informe está en una caja cerrada: solo se le puede decir adónde ir."""
        v = self.ver("""
pagina = sys.modules["ojodedios.informe.pagina"]
leer_recurso = pagina._recurso
SONDA = "\\naddEventListener('hashchange', () => setTimeout(() => parent.postMessage([location.hash.length, document.querySelector('details[open]')?.id === location.hash.slice(1)], '*'), 100));"
pagina._recurso = lambda nombre: type(leer_recurso(nombre))(str(leer_recurso(nombre)) + (SONDA if nombre.endswith(".js") else ""))
pasos("addEventListener('message', ({ data }) => { window.contesta = data; })", """ + self.ABRIR + """ "?document.querySelector('#apartado .ir')", "?(document.querySelector('#apartado .ir').click(), window.contesta)", ("abierto", "window.contesta"), AVERIA)""")
        self.assertTrue(v["abierto"][0] > 8 and v["abierto"][1], v)

    def test_apuntar_los_nombres_y_quitarlos(self):
        v = self.ver("""
hosts.HOSTS = Path(sys.argv[1]).with_name("hosts")
hosts.HOSTS.write_text("127.0.0.1 localhost\\n")
bin_ = Path(sys.argv[1]).with_name("bin")
bin_.mkdir()
(bin_ / "pkexec").write_text('#!/bin/sh\\nexec "$@"\\n')
(bin_ / "pkexec").chmod(0o755)
os.environ["PATH"] = f"{bin_}:{os.environ['PATH']}"
def con_nombre(ctx):
    ctx.estado.virtuales["portal.htb"] = "127.0.0.1"
    return "listo"
escaneo.FASES[:] = [Fase("a", "Nombres", con_nombre)]
TEXTO = "document.getElementById('apartado').innerText"
def fichero(cuando): return lambda: decir(paso=cuando, ve=hosts.HOSTS.read_text())
pasos(MIO, ESCANEAR, ACABADO, "?!document.getElementById('sin-nombre').hidden", ("en marcha", "document.getElementById('sin-nombre').innerText.replace(/\\\\s+/g, ' ').trim()"),
      "document.getElementById('apuntar-ya').click()", "?document.getElementById('apuntar-ya').hidden", fichero("apuntado"),
      "document.getElementById('ver-informe').click()", "document.getElementById('repasar').click()", "document.querySelectorAll('[role=tab]')[2].click()", "?" + TEXTO + ".includes('portal.htb')",
      "document.querySelector('#apartado .quitar').click()", "?" + TEXTO + ".includes('sudo tee')", fichero("quitado"), ("orden", "document.querySelector('#apartado pre').textContent"), AVERIA)""")
        self.assertEqual(v["en marcha"], "portal.htb no está en tu /etc/hosts: tu navegador no sabrá abrirlo. Añadirlo")
        self.assertEqual(v["apuntado"], "127.0.0.1 localhost\n127.0.0.1 portal.htb # eyeofgod 127-0-0-1\n")
        self.assertEqual(v["quitado"], "127.0.0.1 localhost\n")
        self.assertIn("echo '127.0.0.1 portal.htb # eyeofgod 127-0-0-1' | sudo tee -a ", v["orden"])

    def test_vigilar_y_dejarlo(self):
        v = self.ver("""
puesto = []
vigilar.vigilados = lambda preguntar=True: puesto
vigilar.encender = lambda ruta, cada, resultados: puesto.append(vigilar.Vigilado("x", "x", ruta, cada, "2026-12-30 18:00"))
vigilar.apagar = lambda ruta: puesto.clear()
TEXTO = "document.getElementById('apartado').innerText"
pasos(""" + self.ABRIR + """ "document.querySelectorAll('[role=tab]')[3].click()", "?document.querySelectorAll('#apartado [type=radio]').length === 9", "document.querySelector('#apartado [value=\\\\'1d\\\\']').click(); document.querySelector('#apartado .principal').click()",
      "?" + TEXTO + ".includes('Se repite cada día')", ("puesto", TEXTO + ".includes('2026-12-30 18:00')"), "document.querySelector('#apartado .quitar').click()", "?!document.querySelector('#apartado .quitar')", lambda: decir(paso="dejado", ve=puesto), AVERIA)""")
        self.assertEqual(v, {"puesto": True, "dejado": []})


if __name__ == "__main__":
    unittest.main()
