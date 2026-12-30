"""Los truenos y la música de la entrada: se calculan, así que se pueden medir. Y cuándo suenan, con un altavoz de mentira."""

import json
import time
import unittest

from .test_arte import WEB, JavaScriptCore

DIOSES = ("zeus", "kratos", "poseidon", "hades", "atenea", "odin", "anubis")
TRUENOS = ("lejos", "cerca", "encima", "aviso")
HZ = 44100
MEDIR = """
const de = (s) => { const { izquierda, derecha } = s; return { izquierda, derecha, n: izquierda.length, centro: Float32Array.from(izquierda, (x, i) => (x + derecha[i]) / 2) }; };
const pico = (a, desde = 0, hasta = a.length) => { let p = 0; for (let i = desde; i < hasta; i++) p = Math.max(p, Math.abs(a[i])); return p; };
const eficaz = (a, desde = 0, hasta = a.length) => { let s = 0; for (let i = desde; i < hasta; i++) s += a[i] * a[i]; return Math.sqrt(s / (hasta - desde)); };
/* Cuánta fuerza tiene una frecuencia entre dos momentos, con una ventana que no deja que se cuelen las vecinas. */
const fuerza = (a, f, desde, hasta) => {
  const i0 = Math.round(desde * HZ), n = Math.round((hasta - desde) * HZ); let x = 0, y = 0;
  for (let i = 0; i < n; i++) { const v = a[i0 + i] * (0.5 - 0.5 * Math.cos(2 * Math.PI * i / n)), w = 2 * Math.PI * f * i / HZ; x += v * Math.cos(w); y += v * Math.sin(w); }
  return Math.hypot(x, y) * 4 / n;
};
/* Lo grave que es: la frecuencia media, según lo deprisa que cambia la onda. */
const agudeza = (a, desde, hasta) => { let s = 0, d = 0; for (let i = Math.round(desde * HZ) + 1, fin = Math.round(hasta * HZ); i < fin; i++) { s += a[i] * a[i]; d += (a[i] - a[i - 1]) ** 2; } return Math.sqrt(d / s) * HZ / (2 * Math.PI); };
"""


@unittest.skipUnless(JavaScriptCore, "hace falta PyGObject con el JavaScriptCore de WebKitGTK 6")
class ConSonido(unittest.TestCase):
    def setUp(self):
        self.motor = JavaScriptCore.Context.new()
        self.js((WEB / "sonido.js").read_text(encoding="utf-8") + "0")

    def js(self, codigo):
        valor = self.motor.evaluate(codigo, -1)
        if fallo := self.motor.get_exception():
            self.fail(fallo.report())
        return json.loads(valor.to_json(0) or "null")


class Ondas(ConSonido):
    motor_comun = None  # se calculan una sola vez

    def setUp(self):
        if Ondas.motor_comun:
            self.motor = Ondas.motor_comun
            return
        super().setUp()
        Ondas.motor_comun = self.motor
        self.js(f"const HZ = {HZ}; {MEDIR} const truenos = {{}}, musicas = {{}}, castigos = {{}}, castigo = (dios) => castigos[dios] ??= de(Sonido.castigo(dios, HZ)), trueno = (cual) => truenos[cual] ??= de(Sonido.trueno(cual, HZ)), musica = (dios) => musicas[dios] ??= de(Sonido.musica(dios, HZ)); 0")

    def todas(self):
        return [f"trueno('{cual}')" for cual in TRUENOS] + [f"{que}('{dios}')" for que in ("musica", "castigo") for dios in DIOSES]

    def test_suenan_limpias(self):
        """Ni saturan, ni empiezan o acaban de golpe, ni dejan el altavoz empujado hacia un lado."""
        for onda in self.todas():
            with self.subTest(onda):
                n, malas, pico, empieza, acaba, media = self.js(f"""(() => {{ const {{ izquierda: a, derecha: b, n }} = {onda};
                    return [n, a.concat ? 0 : [a, b].reduce((suma, x) => suma + x.filter((v) => !Number.isFinite(v)).length, 0), Math.max(pico(a), pico(b)), Math.max(pico(a, 0, 8), pico(b, 0, 8)),
                            Math.max(pico(a, n - 400), pico(b, n - 400)), Math.abs(a.reduce((x, y) => x + y, 0) / n)]; }})()""")
                self.assertEqual(malas, 0)
                self.assertTrue(HZ < n < 10.5 * HZ, n / HZ)
                self.assertTrue(0.1 < pico <= 0.95, pico)
                self.assertLess(empieza, 0.03)
                self.assertLess(acaba, 0.002)
                self.assertLess(media, 0.002)

    def test_siempre_sale_lo_mismo(self):
        self.assertEqual(self.js("(() => { const a = trueno('cerca').izquierda, b = Sonido.trueno('cerca', HZ).izquierda; return a.length === b.length && a.every((x, i) => x === b[i]); })()"), True)

    def test_el_de_cerca_estalla_y_luego_retumba(self):
        for cual in ("cerca", "encima", "aviso"):
            with self.subTest(cual):
                estallido, luego, chasquido, fondo = self.js(f"""(() => {{ const {{ centro: a, n }} = trueno('{cual}'), s = (x) => Math.round(x * HZ);
                    return [pico(a, 0, s(0.16)) / pico(a), eficaz(a, s(0.9), s(1.4)) / eficaz(a, 0, s(0.3)), agudeza(a, 0, 0.12), agudeza(a, 0.9, 1.5)]; }})()""")
                self.assertGreater(estallido, 0.99)  # con el fogonazo, no después
                self.assertTrue(0.04 < luego < 0.7, luego)
                self.assertGreater(chasquido, 2.2 * fondo)
                self.assertLess(fondo, 420)

    def test_el_lejano_es_un_rumor_grave(self):
        fuerza, grave, llega = self.js("(() => { const { centro: a, n } = trueno('lejos'); return [eficaz(a) / eficaz(trueno('cerca').centro), agudeza(a, 0.2, 2), pico(a, 0, HZ * 0.05) / pico(a)]; })()")
        self.assertLess(fuerza, 0.75)
        self.assertLess(grave, 220)
        self.assertLess(llega, 0.8)  # se acerca, no estalla

    def test_los_acordes_van_a_compas_con_la_entrada(self):
        """Cuatro: al coronarse, al salir el nombre, con el lema ya escrito y al llegar a su sitio. En cada uno mandan sus notas."""
        for dios in DIOSES:
            with self.subTest(dios):
                compas = self.js(f"Sonido.ACORDES.{dios}.map(([cuando, notas]) => [cuando, notas])")
                self.assertEqual([round(cuando, 2) for cuando, _ in compas], [0, 1.1, 2.2, 3.3])
                for cuando, notas in compas:
                    suyas = {n % 12 for n in notas}
                    clases = self.js(f"""(() => {{ const {{ centro }} = musica('{dios}'), clases = Array(12).fill(0);
                        for (let n = 43; n < 80; n++) clases[n % 12] += fuerza(centro, 440 * 2 ** ((n - 69) / 12), {cuando + 0.30}, {cuando + 1.05}) ** 2;
                        return clases; }})()""")
                    self.assertGreater(sum(v for n, v in enumerate(clases) if n in suyas) / sum(clases), 0.72, (cuando, notas, [round(v / max(clases), 2) for v in clases]))

    def test_cada_dios_tiene_la_suya_y_ninguna_grita_mas_que_otra(self):
        niveles = [self.js(f"eficaz(musica('{dios}').centro, 0, 5 * HZ)") for dios in DIOSES]
        self.assertLess(max(niveles) / min(niveles), 1.6, niveles)
        for i, uno in enumerate(DIOSES):
            for otro in DIOSES[i + 1:]:
                with self.subTest(uno, otro=otro):
                    parecido = self.js(f"""(() => {{ const a = musica('{uno}').centro, b = musica('{otro}').centro; let ab = 0, aa = 0, bb = 0;
                        for (let i = 0; i < 5 * HZ; i++) {{ ab += a[i] * b[i]; aa += a[i] * a[i]; bb += b[i] * b[i]; }} return Math.abs(ab) / Math.sqrt(aa * bb); }})()""")
                    self.assertLess(parecido, 0.35)

    def test_el_golpe_de_cada_dios_es_suyo_y_acaba_en_trueno(self):
        """Lo primero es su arma, que no se parece a la de ningún otro; el trueno llega con el rayo, casi medio segundo después."""
        niveles = [self.js(f"eficaz(castigo('{dios}').centro, 0, 1.5 * HZ)") for dios in DIOSES]
        self.assertLess(max(niveles) / min(niveles), 1.6, niveles)
        for i, uno in enumerate(DIOSES):
            with self.subTest(uno):
                empieza, truena = self.js(f"(() => {{ const {{ centro: a }} = castigo('{uno}'), s = (x) => Math.round(x * HZ); return [pico(a, 0, s(0.2)) / pico(a), eficaz(a, s(0.46), s(0.62)) / eficaz(a, s(0.3), s(0.43))]; }})()")
                self.assertGreater(empieza, 0.3)
                self.assertGreater(truena, 1.3)
            for otro in DIOSES[i + 1:]:
                with self.subTest(uno, otro=otro):
                    parecido = self.js(f"""(() => {{ const a = castigo('{uno}').centro, b = castigo('{otro}').centro; let ab = 0, aa = 0, bb = 0;
                        for (let i = 0; i < 0.42 * HZ; i++) {{ ab += a[i] * b[i]; aa += a[i] * a[i]; bb += b[i] * b[i]; }} return Math.abs(ab) / Math.sqrt(aa * bb); }})()""")
                    self.assertLess(parecido, 0.6)

    def test_suena_ancha_pero_no_se_pierde_en_un_solo_altavoz(self):
        for dios in DIOSES:
            with self.subTest(dios):
                junto = self.js(f"""(() => {{ const {{ izquierda: a, derecha: b }} = musica('{dios}'); let ab = 0, aa = 0, bb = 0;
                    for (let i = 0; i < 6 * HZ; i++) {{ ab += a[i] * b[i]; aa += a[i] * a[i]; bb += b[i] * b[i]; }} return [ab / Math.sqrt(aa * bb), Math.sqrt(aa / bb)]; }})()""")
                self.assertTrue(0.15 < junto[0] < 0.97, junto)
                self.assertTrue(0.75 < junto[1] < 1.34, junto)

    def test_el_trueno_y_la_musica_juntos_no_saturan(self):
        for dios in DIOSES:
            with self.subTest(dios):
                self.assertLess(self.js(f"(() => {{ const a = musica('{dios}'), b = trueno('encima'); let p = 0; for (let i = 0; i < b.n; i++) p = Math.max(p, Math.abs(a.izquierda[i] + b.izquierda[i]), Math.abs(a.derecha[i] + b.derecha[i])); return p * Sonido.TOPE; }})()"), 1)

    def test_sirve_para_cualquier_altavoz(self):
        """Los hay lentos, como unos auriculares en modo llamada: ahí los agudos no caben, pero nada puede reventar."""
        for hz in (16000, 22050, 48000):
            for que in ("musica('zeus'", "musica('anubis'", "trueno('encima'"):
                with self.subTest(que, hz=hz):
                    pico = self.js(f"(() => {{ const s = Sonido.{que}, {hz}); return Math.max(...[s.izquierda, s.derecha].map((a) => (a.every(Number.isFinite) ? pico(a) : 99))); }})()")
                    self.assertTrue(0.1 < pico <= 0.95, pico)


class Rapidez(ConSonido):
    def test_estan_a_tiempo(self):
        """Hay un segundo desde que se abre hasta que hace falta la música, y a la vez se está esculpiendo."""
        self.js(f"const HZ = {HZ}; Sonido.musica('atenea', HZ); Sonido.trueno('cerca', HZ); 0")
        for que, tope in (("musica('zeus', HZ)", 1.1), ("musica('kratos', HZ)", 1.1), ("trueno('encima', HZ)", 0.4), ("castigo('kratos', HZ)", 0.8)):
            with self.subTest(que):
                antes = time.process_time()
                self.js(f"Sonido.{que}; 0")
                self.assertLess(time.process_time() - antes, tope)


ALTAVOZ = """
let ahora = 0, permiso = true;
const performance = { now: () => ahora }, contextos = [], obreros = [], sonado = [];
const LARGOS = { lejos: 3, cerca: 2.5, encima: 4, aviso: 2, "golpe zeus": 3.2, zeus: 9, kratos: 9 }; // segundos: por el largo se sabe cuál es
const quien = (onda) => Object.keys(LARGOS).find((cual) => Math.round(LARGOS[cual] * 48000) + (cual === "kratos") === onda?.length);
class Mando {
  constructor() { this.value = 1; this.ordenes = []; }
  setValueAtTime(v, t) { this.ordenes.push(["fija", v, t]); this.value = v; }
  linearRampToValueAtTime(v, t) { this.ordenes.push(["sube", v, t]); this.value = v; }
  setTargetAtTime(v, t, tau) { this.ordenes.push(["tiende", v, t, tau]); this.value = v; }
}
class AudioContext {
  constructor() {
    if (globalThis.sinAltavoz) throw new Error("no hay altavoz");
    Object.assign(this, { sampleRate: 48000, state: permiso ? "running" : "suspended", destination: "altavoz" });
    contextos.push(this);
  }
  get currentTime() { return ahora / 1000; }
  createGain() { return { gain: new Mando(), connect(a) { this.a = a; } }; }
  createBuffer(canales, length, sampleRate) { return { canales, length, sampleRate, copyToChannel() {} }; }
  createBufferSource() {
    return { connect(a) { this.a = a; }, start(cuando = 0, desde = 0) { if (quien(this.buffer)) sonado.push({ cual: quien(this.buffer), momento: ahora, desde, fuente: this }); }, stop(cuando = 0) { this.para = cuando; } };
  }
  cambiar(state) { this.state = state; this.onstatechange?.(); return Promise.resolve(); }
  resume() { return permiso ? this.cambiar("running") : new Promise(() => {}); }
  suspend() { return this.cambiar("suspended"); }
  close() { return this.cambiar("closed"); }
}
class Worker {
  constructor(ruta) { Object.assign(this, { ruta, pedidos: [] }); obreros.push(this); }
  postMessage(pedido) { this.pedidos.push(pedido); }
  terminate() { this.fuera = true; }
}
const pedidos = () => obreros.flatMap((o) => o.pedidos.map(({ cual }) => cual)).sort();
/* El obrero entrega lo que se le pidió. */
const entregar = (...cuales) => { for (const cual of cuales) for (const o of obreros) if (!o.fuera && o.pedidos.some((p) => p.cual === cual)) {
  const n = Math.round(LARGOS[cual] * 48000) + (cual === "kratos"); o.onmessage({ data: { cual, izquierda: { length: n }, derecha: { length: n } } }); } };
/* Cuánto se oye ahora mismo algo: lo suyo por lo de todos. */
const fuerte = ({ fuente }) => { let v = 1; for (let nodo = fuente.a; nodo !== "altavoz"; nodo = nodo.a) v *= nodo.gain.value; return v; };
const oido = () => sonado.map(({ cual, momento, desde }) => [cual, momento, desde]);
const GUSTOS = { volumen: 70, musica: true, truenos: true, silencio: false };
"""


class Altavoz(ConSonido):
    """Qué suena y cuándo, con un altavoz y unos obreros de mentira."""

    def abrir(self, presenta="zeus", **gustos):
        self.js(ALTAVOZ + f"const son = Sonido.abrir({{ ...GUSTOS, ...{json.dumps(gustos)} }}); " + (f"son.presentar('{presenta}'); " if presenta else "") + "0")

    def test_cada_trueno_y_la_musica_suenan_en_su_paso(self):
        self.abrir()
        self.assertEqual(self.js("pedidos()"), ["cerca", "encima", "lejos", "zeus"])
        self.assertEqual(self.js("obreros.map(({ pedidos }) => pedidos.map(({ hz }) => hz)).flat()"), [48000] * 4)
        self.assertEqual(self.js("""entregar("lejos", "cerca", "encima", "zeus");
            for (const [cuando, cual] of [[180, "nubes"], [500, "rayo"], [950, "corona"], [2050, "nombre"], [2400, "lineas"], [3550, "viaje"], [3950, "entrada"], [4450, "fin"]]) { ahora = cuando; son.paso(cual); }
            oido()"""), [["lejos", 180, 0], ["cerca", 500, 0], ["encima", 950, 0], ["zeus", 950, 0]])
        self.assertAlmostEqual(self.js("fuerte(sonado[3])"), self.js("Sonido.TOPE") * 0.7 ** 1.5, places=5)
        self.assertEqual(self.js("obreros.map((o) => o.fuera)"), [True, True])  # hecho su trabajo, se van

    def test_callado_no_enciende_nada(self):
        for gustos in ({"silencio": True}, {"volumen": 0}, {"musica": False, "truenos": False}):
            with self.subTest(gustos):
                self.motor = JavaScriptCore.Context.new()
                self.js((WEB / "sonido.js").read_text(encoding="utf-8") + "0")
                self.abrir(**gustos)
                self.assertEqual(self.js("""son.paso("nubes"); son.paso("corona"); son.callar(); [contextos.length, obreros.length, son.espera()]"""), [0, 0, False])

    def test_se_puede_querer_solo_la_musica_o_solo_los_truenos(self):
        for gustos, pide, suena in (({"truenos": False}, ["zeus"], ["zeus"]), ({"musica": False}, ["cerca", "encima", "lejos"], ["lejos", "cerca", "encima"])):
            with self.subTest(gustos):
                self.motor = JavaScriptCore.Context.new()
                self.js((WEB / "sonido.js").read_text(encoding="utf-8") + "0")
                self.abrir(**gustos)
                self.assertEqual(self.js("pedidos()"), pide)
                self.assertEqual(self.js("""entregar(...pedidos()); for (const cual of ["nubes", "rayo", "corona"]) son.paso(cual); [oido().map(([cual]) => cual), son.espera()]"""), [suena, False])

    def test_la_entrada_espera_a_la_musica_pero_no_para_siempre(self):
        self.abrir("kratos")
        self.assertTrue(self.js("ahora = 900; son.espera()"))
        self.assertTrue(self.js("entregar('lejos', 'cerca', 'encima'); son.espera()"))
        self.assertFalse(self.js("ahora = 5000; son.espera()"))
        self.assertFalse(self.js("ahora = 900; entregar('kratos'); son.espera()"))

    def test_lo_que_llega_tarde_no_descoloca_nada(self):
        """La música entra por donde iría ya; un trueno, si es por poco, desde el principio, y si no se calla."""
        self.abrir()
        self.js("""ahora = 180; son.paso("nubes"); ahora = 400; entregar("lejos"); ahora = 500; son.paso("rayo"); ahora = 950; son.paso("corona"); ahora = 1200; entregar("cerca", "encima", "zeus"); 0""")
        self.assertEqual(self.js("oido()"), [["lejos", 400, 0], ["encima", 1200, 0], ["zeus", 1200, 0.25]])

    def test_si_la_cortan_se_apaga_sin_golpe(self):
        self.abrir()
        self.js("""entregar("lejos", "cerca", "encima", "zeus"); ahora = 950; son.paso("corona"); ahora = 2000; son.callar(); 0""")
        self.assertEqual(self.js("sonado.map(fuerte)"), [0, 0])
        for para in self.js("sonado.map(({ fuente }) => fuente.para)"):
            self.assertTrue(2.2 < para < 2.8, para)
        self.assertEqual(self.js("""son.paso("nubes"); son.paso("corona"); oido().length"""), 2)

    def test_si_la_cortan_antes_de_tiempo_ya_no_suena(self):
        self.abrir()
        self.assertEqual(self.js("""son.paso("nubes"); son.paso("corona"); son.callar(); entregar("lejos", "encima", "zeus"); oido()"""), [])

    def test_si_no_dejan_sonar_no_sale_luego_a_destiempo(self):
        """Un navegador no deja que una página suene hasta que se pulsa algo en ella."""
        self.js("0")
        self.js(ALTAVOZ + "permiso = false; const son = Sonido.abrir(GUSTOS); son.presentar('zeus'); 0")
        self.assertEqual(self.js("""entregar("lejos", "cerca", "encima", "zeus"); ahora = 950; son.paso("corona"); ahora = 9000; permiso = true; contextos[0].cambiar("running"); [oido(), son.espera()]"""), [[], False])

    def test_un_altavoz_que_tarda_en_despertar_no_se_pierde_el_principio(self):
        self.js(ALTAVOZ + "permiso = false; const son = Sonido.abrir(GUSTOS); son.presentar('zeus'); 0")
        self.assertEqual(self.js("""entregar("lejos"); ahora = 180; son.paso("nubes"); ahora = 260; contextos[0].cambiar("running"); oido()"""), [["lejos", 260, 0]])

    def test_sin_altavoz_todo_sigue_igual(self):
        for falta in ("globalThis.sinAltavoz = true;", "globalThis.AudioContext = undefined;"):
            with self.subTest(falta):
                self.motor = JavaScriptCore.Context.new()
                self.js((WEB / "sonido.js").read_text(encoding="utf-8") + "0")
                self.js(ALTAVOZ.replace("class AudioContext", "globalThis.AudioContext = class") + falta + "const son = Sonido.abrir(GUSTOS); son.presentar('zeus'); 0")
                self.assertEqual(self.js("""son.paso("corona"); son.tronar(); son.poner({ volumen: 10 }); son.callar(); [obreros.length, son.espera()]"""), [0, False])

    def test_si_el_altavoz_se_atasca_lo_deja_por_imposible_y_lo_dice(self):
        """Con el servidor de sonido a medias, encenderlo para la ventana medio minuto. Que no pase dos veces."""
        self.js(ALTAVOZ + """let avisos = 0; const crear = AudioContext.prototype.createBufferSource; AudioContext.prototype.createBufferSource = function () { ahora += 30000; return crear.call(this); };
            const son = Sonido.abrir(GUSTOS, () => avisos++); son.presentar("zeus"); 0""")
        self.assertEqual(self.js("[avisos, obreros.length, son.espera()]"), [1, 0, False])
        self.assertEqual(self.js("""son.paso("corona"); son.tronar(); son.presentar("zeus"); [avisos, contextos.length, oido()]"""), [1, 1, []])
        self.assertEqual(self.js("""son.poner({ silencio: false }); son.tronar(); avisos"""), 2)  # si lo vuelven a encender, se intenta otra vez

    def test_si_un_obrero_falla_no_se_le_espera(self):
        self.abrir()
        self.assertEqual(self.js("""for (const o of obreros) o.onerror({ preventDefault() {} }); [son.espera(), son.paso("corona") ?? 0, oido()]"""), [False, 0, []])

    def test_el_volumen_cambia_mientras_suena(self):
        self.abrir()
        self.js("""entregar("encima", "zeus"); son.paso("corona"); son.poner({ volumen: 20 }); 0""")
        self.assertAlmostEqual(self.js("fuerte(sonado[1])"), self.js("Sonido.TOPE") * 0.2 ** 1.5, places=5)
        self.assertEqual(self.js("son.poner({ silencio: true }); fuerte(sonado[1])"), 0)

    def test_al_quedarse_callado_el_altavoz_descansa(self):
        """Encendido gasta, aunque no suene nada."""
        self.abrir()
        self.js("""entregar("lejos", "cerca", "encima", "zeus"); for (const cual of ["nubes", "rayo", "corona", "fin"]) son.paso(cual); 0""")
        self.assertEqual(self.js("sonado.slice(0, 3).forEach(({ fuente }) => fuente.onended()); contextos[0].state"), "running")
        self.assertEqual(self.js("sonado[3].fuente.onended(); contextos[0].state"), "suspended")
        self.assertEqual(self.js("""son.tronar(); entregar("aviso"); [contextos.length, contextos[0].state, oido().at(-1)[0]]"""), [1, "running", "aviso"])  # y despierta si hace falta

    def test_descansa_tambien_si_lo_ultimo_que_suena_acaba_antes_que_la_entrada(self):
        self.abrir(musica=False)
        self.js("""entregar("lejos", "cerca", "encima"); for (const cual of ["nubes", "rayo", "corona"]) son.paso(cual); sonado.forEach(({ fuente }) => fuente.onended()); 0""")
        self.assertEqual(self.js("contextos[0].state"), "running")  # aún podría sonar algo
        self.assertEqual(self.js("son.paso('fin'); contextos[0].state"), "suspended")

    def test_al_repetir_la_entrada_no_se_apaga_para_volver_a_encenderse(self):
        self.abrir()
        self.assertEqual(self.js("""let siestas = 0; const dormir = contextos[0].suspend; contextos[0].suspend = function () { siestas++; return dormir.call(this); };
            son.presentar("zeus"); siestas"""), 0)

    def test_un_trueno_corto_no_se_amontona_con_el_anterior(self):
        self.abrir(None)
        self.js("""son.tronar(); entregar("aviso"); ahora = 300; son.tronar(); 0""")
        self.assertEqual(self.js("pedidos()"), ["aviso"])  # se calcula una vez
        self.assertEqual(self.js("[oido(), sonado.map((s) => fuerte(s) > 0)]"), [[["aviso", 0, 0], ["aviso", 300, 0]], [False, True]])

    def test_el_golpe_se_calcula_antes_de_que_haga_falta(self):
        """Con el escaneo recién empezado, y sin que suene nada ni el altavoz se quede encendido."""
        self.abrir(None)
        self.assertEqual(self.js("""son.preparar("zeus"); entregar("golpe zeus"); [pedidos(), oido(), contextos[0].state]"""), [["golpe zeus"], [], "suspended"])
        self.assertEqual(self.js("""ahora = 5000; son.castigar("zeus"); ahora = 5400; son.castigar("zeus"); [pedidos(), oido(), sonado.map((s) => fuerte(s) > 0)]"""),
                         [["golpe zeus"], [["golpe zeus", 5000, 0], ["golpe zeus", 5400, 0]], [False, True]])

    def test_en_silencio_ni_se_calcula(self):
        self.abrir(None, silencio=True)
        self.assertEqual(self.js("""son.preparar("zeus"); son.castigar("zeus"); [contextos.length, obreros.length]"""), [0, 0])

    def test_la_segunda_vez_no_hay_que_calcular_nada(self):
        self.abrir()
        self.js("""entregar("lejos", "cerca", "encima", "zeus"); son.paso("corona"); son.callar(); son.presentar("zeus"); 0""")
        self.assertEqual(self.js("[obreros.length, son.espera()]"), [2, False])
        self.assertEqual(self.js("""son.presentar("kratos"); pedidos()"""), ["cerca", "encima", "kratos", "lejos", "zeus"])


class Obrero(unittest.TestCase):
    @unittest.skipUnless(JavaScriptCore, "hace falta PyGObject con el JavaScriptCore de WebKitGTK 6")
    def test_calcula_lo_que_se_le_pide_y_lo_entrega_sin_copiarlo(self):
        motor = JavaScriptCore.Context.new()
        valor = motor.evaluate("""var oye, dado = []; globalThis.WorkerGlobalScope = class {}; globalThis.addEventListener = (que, hacer) => { oye = hacer; }; globalThis.postMessage = (...cosas) => dado.push(cosas);"""
                               + (WEB / "sonido.js").read_text(encoding="utf-8")
                               + """; for (const cual of ["aviso", "hades", "golpe hades"]) oye({ data: { cual, hz: 16000 } });
                                  dado.map(([{ cual, izquierda, derecha }, traspasa]) => [cual, izquierda.length > 16000, izquierda.length === derecha.length, traspasa[0] === izquierda.buffer && traspasa[1] === derecha.buffer])""", -1)
        self.assertIsNone(motor.get_exception())
        self.assertEqual(json.loads(valor.to_json(0)), [["aviso", True, True, True], ["hades", True, True, True], ["golpe hades", True, True, True]])


if __name__ == "__main__":
    unittest.main()
