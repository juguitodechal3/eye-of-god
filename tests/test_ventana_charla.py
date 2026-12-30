"""La charla con el dios en la ventana de verdad, en una pantalla que no se ve."""

import json
import unittest

from tests import test_ventana

# Una IA que dice «Uno» y espera a que le dejen seguir, y un escaneo corto con un fallo que se las da de listo.
CHARLA = test_ventana.Personalizar.GESTOS + """
import threading
from ojodedios.modelo import Hallazgo
from ojodedios.oraculo import motores
sigue, preguntas = threading.Event(), []
def habla(sistema, datos, charla, modelo, callar):
    preguntas.append(charla[-1])
    yield "Uno "
    while not sigue.wait(0.01):
        if callar.is_set():
            return
    yield "`dos`\\n\\n- tres"
motores.MOTORES["claude"] = motores.Motor("De mentira", "Va muy lejos.", habla)
def corta(ctx):
    ctx.hallazgo(Hallazgo("t", "<img src=x onerror=alert(1)>", "alta", "confirmada", "127.0.0.1", url="http://127.0.0.1/<b>x</b>"))
    return "listo"
escaneo.FASES[:] = [Fase("a", "Corta", corta)]
HABLA = '''(() => { const charla = document.getElementById("charla"), figura = document.getElementById("figura").getBoundingClientRect(), caja = charla.getBoundingClientRect();
  const turnos = [...charla.querySelectorAll("#dicho > li")];
  return { se_ve: caja.height > 0, debajo: !caja.height || caja.top >= figura.bottom - 1, turnos: turnos.map((t) => t.textContent), codigo: [...charla.querySelectorAll("code")].map((c) => c.textContent),
    puntos: charla.querySelectorAll("#dicho ul li").length, callar: !document.getElementById("callar").hidden, ajeno: charla.querySelectorAll("img, b b").length, quien: document.getElementById("quien-habla").textContent, averia: document.getElementById("averia").textContent }; })()'''
def como(paso, seguir):
    preguntar(HABLA, lambda dicho: (decir(paso=paso, **dicho), seguir()))
def escanear(seguir):
    preguntar("(() => { objetivo.value = '127.0.0.1'; document.querySelector('[name=permiso][value=mio]').click(); escanear.click(); return 1; })()", lambda _: cuando_js("!document.getElementById('ver-informe').hidden", seguir))
def pregunto(texto):
    programa.vista.evaluate_javascript(f"pregunta.value = {json.dumps(texto)}; document.querySelector('#preguntar [type=submit]').click()", -1, None, None, None, None)
CALLADO = "document.getElementById('charla').getAttribute('aria-busy') === 'false' && document.querySelectorAll('#dicho > li').length"
"""


class Charla(test_ventana.EnPantallaAparte):
    def probar(self, gustos: dict, guion: str) -> list[dict]:
        (self.casa / "gustos.json").write_text(json.dumps({"intro": False, "silencio": True, "dios": "kratos"} | gustos))
        salidas, codigo = self.acabar(self.lanzar(CHARLA + guion))
        self.assertEqual(codigo, 0, salidas)
        self.assertEqual([s["averia"] for s in salidas if s.get("averia")], [])
        return salidas

    def test_al_acabar_el_dios_cuenta_solo_lo_que_ha_visto(self):
        antes, despues = self.probar({}, """
def acabado():
    cuando_js(CALLADO, lambda: como("despues", programa.ventana.close))
cuando(abierta, lambda: como("antes", lambda: escanear(acabado)))""")
        self.assertEqual((antes["se_ve"], despues["se_ve"], despues["debajo"], despues["quien"], despues["callar"], despues["ajeno"]), (False, True, True, "Kratos", False, 0))
        self.assertEqual(len(despues["turnos"]), 1)
        self.assertIn("No lo repetiré", despues["turnos"][0])
        self.assertIn("<img src=x onerror=alert(1)>", despues["turnos"][0])

    def test_se_le_pregunta_se_ve_lo_que_va_diciendo_y_se_le_puede_callar(self):
        pensando, callado, fin = self.probar({"voz": "claude"}, """
def pensando():
    como("pensando", lambda: pulsar("#callar", lambda: cuando_js(CALLADO, lambda: como("callado", otra))))
def otra():
    sigue.set()
    pregunto("¿y <i>qué</i>?")
    cuando_js(CALLADO + " === 3", lambda: como("fin", lambda: programa.ventana.close()))
cuando(abierta, lambda: escanear(lambda: cuando_js("document.getElementById('dicho').textContent.includes('Uno')", pensando)))""")
        self.assertEqual((pensando["callar"], callado["callar"], fin["callar"]), (True, False, False))
        self.assertIn("Uno", callado["turnos"][0])
        self.assertEqual(fin["turnos"][1:2], ["¿y <i>qué</i>?"])
        self.assertEqual((fin["codigo"], fin["puntos"], fin["ajeno"]), (["dos"], 1, 0))

    def test_si_se_le_pide_que_no_hable_no_esta(self):
        dicho, = self.probar({"voz": "nada"}, """
cuando(abierta, lambda: escanear(lambda: GLib.timeout_add(500, lambda: como("fin", programa.ventana.close) and False)))""")
        self.assertEqual((dicho["se_ve"], dicho["turnos"]), (False, []))

    def test_tambien_se_habla_de_un_informe_viejo_y_se_queda_a_su_lado(self):
        cerrada, abierta = self.probar({}, """
def informe():
    como("cerrada", lambda: pulsar("#hablar", lambda: cuando_js(CALLADO, lambda: preguntar('''(() => { const pagina = document.getElementById("pagina").getBoundingClientRect(), charla = document.getElementById("charla").getBoundingClientRect();
      return { aparte: charla.right <= pagina.left + 1 && charla.width > 200 && pagina.width > 400, pulsado: document.getElementById("hablar").getAttribute("aria-pressed") }; })()''', lambda r: (decir(**r), programa.ventana.close())))))
cuando(abierta, lambda: escanear(lambda: pulsar("#ver-informe", lambda: cuando_js("document.body.dataset.vista === 'informe'", informe))))""")
        self.assertFalse(cerrada["se_ve"])
        self.assertEqual(abierta, {"aparte": True, "pulsado": "true"})

    def test_al_elegir_quien_piensa_dice_adonde_va_lo_que_se_le_cuenta(self):
        r, = self.probar({"modelo": "sonnet", "voz": "api"}, """
def elegido():
    preguntar("[document.getElementById('llega').textContent, document.querySelector('[name=modelo]').value]", lambda r: (decir(r=r, voz=gustos.cargar().voz, modelo=gustos.cargar().modelo), programa.ventana.close()))
cuando(abierta, lambda: pulsar("#ir-a-personalizar", lambda: cuando_js("document.getElementById('llega').textContent", lambda: pulsar("[name=voz][value=claude]", lambda: cuando(lambda: gustos.cargar().voz == "claude", elegido)))))""")
        self.assertEqual(r, {"r": ["Va muy lejos.", ""], "voz": "claude", "modelo": ""})


if __name__ == "__main__":
    unittest.main()
