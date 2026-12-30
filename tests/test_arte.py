"""El dibujo de la ventana: Zeus, su ojo vivo, el halo, el rayo y la entrada. Ejecuta el arte.js de verdad, con el motor de WebKit y sin ventana."""

import json
import re
import time
import unittest
from colorsys import rgb_to_hsv
from math import atan2, dist, hypot, pi
from pathlib import Path
from statistics import mean

try:
    import gi
    gi.require_version("JavaScriptCore", "6.0")
    from gi.repository import JavaScriptCore
except (ImportError, ValueError):
    JavaScriptCore = None

PROGRAMA = Path(__file__).resolve().parent.parent / "ojodedios"
WEB = PROGRAMA / "programa/web"
TEMA = dict(re.findall(r"(--\w+): (#[0-9a-f]{6});", (PROGRAMA / "informe/tema.css").read_text(encoding="utf-8").split("@media")[0]))
COLUMNAS, FILAS, FORMA = 148, 96, 5 / 9  # como se ve en una ventana normal: casillas de 5 × 9 píxeles
RADIO = min(COLUMNAS * FORMA, FILAS) * 0.47  # hasta donde llega el halo, en altos de casilla
AMARILLO, CIAN = (35 / 360, 60 / 360), (160 / 360, 190 / 360)
# Lo justo de un navegador para que el dibujo viva: la pantalla va a 60 imágenes por segundo, el reloj lo mueve la prueba y cada letra pinta entera su casilla.
NAVEGADOR = """
const ANCHO = 320, ALTO = 300, HALO = 138, PANTALLA = 1000 / 60, pendientes = [], observadores = []; // una ventana pequeña, con casillas de 4 × 7 píxeles
const COLORES = TEMA;
let ahora = 0, imagen = null, anchura = 0, pintadas = 0;
const lienzo = () => ({
  clientWidth: ANCHO, clientHeight: ALTO, isConnected: true, getBoundingClientRect: () => ({ x: 0, y: 0, width: ANCHO, height: ALTO }),
  getContext: () => ({
    createImageData: (ancho, alto) => ({ data: new Uint8ClampedArray(ancho * alto * 4), ancho }),
    getImageData: (x, y, ancho, alto) => ({ data: new Uint8ClampedArray(ancho * alto * 4).fill(255) }),
    putImageData(nueva) { imagen = nueva.data; anchura = nueva.ancho; pintadas++; }, save() {}, beginPath() {}, rect() {}, clip() {}, fillText() {}, restore() {},
  }),
});
const documento = { documentElement: {}, hidden: false, hasFocus: () => true, addEventListener() {}, createElement: lienzo };
Object.assign(globalThis, {
  devicePixelRatio: 1, innerWidth: 1286, innerHeight: 866, performance: { now: () => ahora }, matchMedia: () => ({ matches: QUIETO }),
  document: documento, ResizeObserver: class { constructor(avisar) { observadores.push(avisar); } observe() {} },
  getComputedStyle: () => ({ getPropertyValue: (nombre) => COLORES[nombre] ?? "#000040" }),
  setTimeout: (hacer, espera) => pendientes.push([ahora + espera, hacer]),
  requestAnimationFrame: (hacer) => pendientes.push([(Math.floor(ahora / PANTALLA + 1e-6) + 1) * PANTALLA, hacer]),
});
Math.random = () => 0.5; // sin sobresaltos por su cuenta
const tela = lienzo(), marco = lienzo(), medir = (ancho) => { tela.clientWidth = ancho; for (const avisar of observadores) avisar(); };
const casillas = (hacer) => { // [columna y fila, en píxeles desde el centro, y los tres colores] de cada una de la mitad izquierda, la de siempre
  for (let y = 3; y < ALTO; y += 7) for (let x = 2; x < ANCHO; x += 4) {
    const i = (y * anchura + x) * 4;
    hacer(x - ANCHO / 2, y - ALTO / 2, imagen[i], imagen[i + 1], imagen[i + 2]);
  }
};
/* Deja pasar el tiempo. Tras cada imagen nueva apunta lo que diga `mira`. */
const pasar = (segundos, mira = () => 0) => {
  const vistas = [], fin = ahora + segundos * 1000;
  for (;;) {
    pendientes.sort((a, b) => a[0] - b[0]);
    if (!pendientes.length || pendientes[0][0] > fin) break;
    const [cuando, hacer] = pendientes.shift(), antes = pintadas;
    ahora = Math.max(ahora, cuando);
    hacer(ahora);
    if (pintadas > antes) vistas.push([ahora / 1000, mira()]);
  }
  ahora = fin;
  return vistas;
};
/* Dónde cae un rayo, en vueltas del halo: fuera de la cabeza solo él es rojo. */
const rayo = () => {
  let lejos = HALO * 0.95, lugar = null;
  casillas((x, y, rojo) => { const r = Math.hypot(x, y); if (rojo > 200 && r > lejos) [lejos, lugar] = [r, (Math.atan2(x, -y) / (2 * Math.PI) + 1) % 1]; });
  return lugar;
};
const rayos = (segundos) => pasar(segundos, rayo).filter(([, lugar]) => lugar !== null);
const pupila = () => { // el centro de lo verde que hay en la cara
  let suma = 0, x0 = 0, y0 = 0;
  casillas((x, y, rojo, verde) => { if (verde > 60 && Math.hypot(x, y) < HALO * 0.6) { suma += verde; x0 += x * verde; y0 += y * verde; } });
  return suma ? [x0 / suma / 4, y0 / suma / 7] : null;
};
const luz = () => { let suma = 0, n = 0; casillas((x, y, ...color) => { n++; suma += color.reduce((s, c, i) => s + [0.2126, 0.7152, 0.0722][i] * (c / 255) ** 2.2, 0); }); return suma / n; };
const foto = () => { const todas = []; casillas((x, y, ...color) => todas.push(...color)); return todas; };
let caidas = 0;
const ojo = Arte.montar(tela, marco, () => caidas++);
ojo.poner({ animo: "ANIMO" });
"""


CLAROS = {"--tinta": "#0000c0", "--oro": "#ff0000", "--iris": "#00ff00"}  # así solo el rayo y la corona tienen rojo, y solo el ojo, verde


def navegador(animo, quieto=False, colores=CLAROS):
    return NAVEGADOR.replace("TEMA", json.dumps(colores)).replace("QUIETO", json.dumps(quieto)).replace("ANIMO", animo)


@unittest.skipUnless(JavaScriptCore, "hace falta PyGObject con el JavaScriptCore de WebKitGTK 6")
class ConMotor(unittest.TestCase):
    def setUp(self):
        self.motor = JavaScriptCore.Context.new()
        self.js("\n".join((WEB / fichero).read_text(encoding="utf-8") for fichero in ("dioses.js", "arte.js")) + "0")

    def js(self, codigo):
        valor = self.motor.evaluate(codigo, -1)
        if fallo := self.motor.get_exception():
            self.fail(fallo.report())
        return json.loads(valor.to_json(0) or "null")

    def lo_que_cuesta(self, codigo, imagenes):
        """Segundos de procesador por imagen, en la mejor de varias tandas: puede que el equipo esté ocupado. La primera solo calienta el motor."""
        self.js(codigo)
        def tanda():
            antes = time.process_time()
            self.js(codigo)
            return (time.process_time() - antes) / imagenes
        return min(tanda() for _ in range(4))


def cambios_de_luz(luces):
    """Cada vez que la luz de la imagen deja de subir y baja, o al revés, si se nota."""
    giros, extremo, sube = [], luces[0][1], True
    for momento, luz in luces:
        if (luz > extremo) == sube:
            extremo = luz
        elif abs(luz - extremo) > 0.03:
            giros.append(momento)
            extremo, sube = luz, not sube
    return giros


class ConZeus(ConMotor):
    def setUp(self):
        super().setUp()
        self.js(f"""const TEMA = {json.dumps(TEMA)}, tinte = Arte.tenir((nombre) => TEMA[nombre]), nube = Arte.esculpir("zeus");
            const escena = (columnas, filas, cambios) => ({{ lugar: {{ c: columnas / 2, f: filas / 2, radio: Math.min(columnas * {FORMA}, filas) * 0.47 }}, nube, tiempo: 1, ...cambios }}); 0""")


class Rapidez(ConZeus):
    def test_una_imagen_se_compone_en_un_suspiro(self):
        """Si costara lo que antes, 40 milisegundos, no habría manera de ir al paso de la pantalla."""
        mover = "for (let i = 0; i < 30; i++) Arte.componer(hoja, escena(148, 96, { lluvia: 1, tiempo: i / 60, giro: Math.sin(i / 20) * 0.4, rayos: [{ lugar: 0.1, semilla: 3 }] }), tinte); 0"
        self.js("const hoja = Arte.cuadro(148, 96, 5 / 9); 0")
        self.assertLess(self.lo_que_cuesta(mover, 30), 0.012)

    def test_con_la_cabeza_quieta_cuesta_mucho_menos(self):
        """Es como está casi siempre: no hay por qué esculpir su luz otra vez."""
        self.js("""const hoja = Arte.cuadro(148, 96, 5 / 9), componer = (veces, giro) => { for (let i = 0; i < veces; i++) Arte.componer(hoja, escena(148, 96, { lluvia: 1, tiempo: i / 60, giro: giro(i) }), tinte); };
            componer(150, (i) => Math.sin(i / 20) * 0.4); componer(150, () => 0.1); 0""")
        def cuesta(giro):
            antes = time.process_time()
            self.js(f"componer(200, {giro}); 0")
            return time.process_time() - antes
        self.assertLess(cuesta("() => 0.1"), 0.6 * cuesta("(i) => Math.sin(i / 20) * 0.4"))


class Dibujo(ConZeus):
    def componer(self, columnas=COLUMNAS, filas=FILAS, **cambios):
        """De cada casilla con algo: qué es, su letra y su color."""
        que, letras, *colores = self.js(f"""(() => {{ const q = Arte.cuadro({columnas}, {filas}, {FORMA}); Arte.componer(q, escena({columnas}, {filas}, {json.dumps(cambios)}), tinte);
            return [q.que, q.letra, q.rojo, q.verde, q.azul].map((hoja) => Array.from(hoja)); }})()""")
        nombres = {n: nombre for nombre, n in self.js("Arte.QUE").items()}
        self.assertEqual(len(que), columnas * filas)
        return {(i % columnas, i // columnas): (nombres[k], letra, color) for i, (k, letra, color) in enumerate(zip(que, letras, zip(*colores))) if k or letra}

    def de(self, cual, **cambios):
        return {sitio: color for sitio, (que, _, color) in self.componer(**cambios).items() if que == cual}

    def tono(self, colores):
        """El matiz medio, de 0 a 1, de los que no son casi grises, y cuántos son de esos."""
        vivos = [h for h, s, v in (rgb_to_hsv(*(min(1, c / 255) for c in color)) for color in colores) if s > 0.35 and v > 0.08]
        return mean(vivos), len(vivos) / len(colores)

    def test_a_cualquier_tamano_cada_casilla_lleva_una_letra_y_su_color(self):
        for columnas, filas in ((COLUMNAS, FILAS), (105, 42), (40, 90), (12, 8)):
            for giro, cabeceo, abierto in ((0, 0, 1), (0.42, 0.18, 0.5), (-0.42, -0.18, 0)):
                with self.subTest(columnas=columnas, giro=giro):
                    casillas = self.componer(columnas, filas, giro=giro, cabeceo=cabeceo, lluvia=1, destello=0.5, ojo={"x": 1, "y": -1, "abierto": abierto}, rayos=[{"lugar": 0.3, "semilla": 5}])
                    self.assertTrue(casillas)
                    self.assertEqual([x for x in casillas.values() if x[0] == "nada" or not "!" <= chr(x[1]) <= "~" or not all(0 <= c < 2000 for c in x[2])], [])

    def test_el_halo_escribe_lo_que_le_digan_tambien_con_acentos_y_en_griego(self):
        alfabeto = self.js("Array.from(Arte.ALFABETO)")
        for texto, letras in (("ñÁü¿Ç", "nAuC"), ("ΖΕΥΣ", "ZEYΣ"), ("Οδύσσεια", "Oδυσεια"), ("ñandu.es", "nandu.es"), ("漢字", ""), ("   ", "")):
            with self.subTest(texto):
                usadas = {alfabeto[letra - 32] for que, letra, _ in self.componer(texto=texto).values() if que == "halo"}
                self.assertEqual(usadas, set(letras))

    def test_la_corona_y_el_rayo_son_amarillos_y_el_ojo_no(self):
        for cual, (desde, hasta), cuantos in (("corona", AMARILLO, 0.6), ("rayo", AMARILLO, 0.6), ("ojo", CIAN, 0.4)):  # del ojo, solo el iris
            with self.subTest(cual):
                tono, vivos = self.tono(self.de(cual, rayos=[{"lugar": 0.1, "semilla": 3}] if cual == "rayo" else []).values())
                self.assertTrue(desde < tono < hasta, tono * 360)
                self.assertGreater(vivos, cuantos)

    def test_lleva_una_corona_de_laurel_y_un_solo_ojo_vivo(self):
        corona = self.de("corona")
        self.assertGreater(len(corona), 200)
        self.assertLess(max(f for _, f in corona), FILAS / 2)  # por encima de los ojos
        izquierda = sum(c < COLUMNAS / 2 for c, _ in corona)
        self.assertLess(abs(izquierda - (len(corona) - izquierda)), len(corona) / 2)  # una rama a cada lado
        ojo = self.de("ojo")
        self.assertGreater(len(ojo), 20)
        self.assertLess(max(c for c, _ in ojo), COLUMNAS / 2)
        self.assertEqual(self.de("ojo", ojo={"abierto": 0}), {})

    def test_el_rayo_sale_del_ojo_y_cae_donde_ha_aparecido_algo(self):
        iris = self.de("ojo")
        for lugar in (0.02, 0.2, 0.45, 0.7, 0.93):
            with self.subTest(lugar):
                rayo = self.de("rayo", rayos=[{"lugar": lugar, "semilla": 3, "ramas": 0}])
                self.assertLess(min(dist(a, b) for a in rayo for b in iris), 2)
                lejos, vuelta = max((hypot(x, y), atan2(x, -y) / (2 * pi) % 1) for x, y in (((c + 0.5 - COLUMNAS / 2) * FORMA, f + 0.5 - FILAS / 2) for c, f in rayo))
                self.assertGreater(lejos, RADIO)
                self.assertAlmostEqual(vuelta, lugar, delta=0.02)

    def test_el_rayo_crece_desde_el_ojo(self):
        largos = [len(self.de("rayo", rayos=[{"lugar": 0.2, "semilla": 3, "ramas": 0, "avance": avance}])) for avance in (0.2, 0.5, 0.8, 1)]
        self.assertEqual(largos, sorted(set(largos)))

    def test_la_cabeza_gira_sin_saltos(self):
        """De lado a lado en 120 pasos: en todos se mueve algo y ninguno se aparta mucho de los demás."""
        pasos = self.js("""(() => { const q = Arte.cuadro(148, 96, 5 / 9), pasos = []; let antes = null;
            for (let i = 0; i <= 120; i++) {
              Arte.componer(q, escena(148, 96, { halo: 0, giro: -0.42 + 0.84 * i / 120, cabeceo: 0.18 * Math.cos(i / 40) }), tinte);
              if (antes) pasos.push(q.verde.reduce((suma, v, k) => suma + Math.abs(v - antes[k]), 0) / q.casillas);
              antes = q.verde.slice();
            }
            return pasos; })()""")
        self.assertGreater(min(pasos), 0.1)
        self.assertLess(max(pasos), 3 * mean(pasos))

    def test_si_casi_no_se_mueve_las_letras_no_tiemblan(self):
        cambian = self.js("""(() => { const q = Arte.cuadro(148, 96, 5 / 9); let antes = null, cambian = 0;
            for (let i = 0; i < 20; i++) {
              Arte.componer(q, escena(148, 96, { halo: 0, giro: 0.1 + 0.0025 * (i % 2) }), tinte);
              if (i > 1) cambian += q.letra.reduce((n, l, k) => n + (l !== antes[k]), 0) / 18;
              antes = q.letra.slice();
            }
            return cambian; })()""")
        self.assertLess(cambian, 140)  # de unas tres mil; si cada una fuera a lo suyo, serían 200

    def test_nada_se_queda_pegado_de_la_imagen_anterior(self):
        """Ni un giro tan lento que en cada imagen no se nota, ni la luz de un rayo que ya pasó."""
        distancia = lambda guion: self.js(f"""(() => {{ const verde = (q) => q.verde.map((v, i) => (q.letra[i] ? v : 0)), q = Arte.cuadro(148, 96, 5 / 9), limpio = Arte.cuadro(148, 96, 5 / 9);
            const poner = (hoja, cambios) => Arte.componer(hoja, escena(148, 96, {{ halo: 0, ...cambios }}), tinte);
            {guion}
            const a = verde(q), b = verde(limpio); return a.reduce((suma, v, i) => suma + Math.abs(v - b[i]), 0) / a.length; }})()""")
        self.assertGreater(distancia("poner(q, { giro: 0 }); poner(limpio, { giro: 0.2 });"), 4)
        self.assertLess(distancia("for (let i = 0; i <= 500; i++) poner(q, { giro: 0.0004 * i }); poner(limpio, { giro: 0.2 });"), 0.4)
        self.assertLess(distancia("poner(q, { foco: { desde: [0.8, 0, 0.45], fuerza: 0.5 } }); poner(q, {}); poner(limpio, {});"), 0.01)
        self.assertLess(distancia("poner(q, { forja: 0.4 }); poner(q, {}); poner(limpio, {});"), 0.01)


class Vivo(ConMotor):
    def montar(self, animo="trabajo", quieto=False):
        self.js(navegador(animo, quieto) + "pasar(3); 0")

    def test_se_mueve_al_paso_de_la_pantalla(self):
        self.montar()
        self.assertGreaterEqual(len(self.js("ojo.mirar(1200, 100); pasar(0.5)")), 28)
        self.assertGreaterEqual(len(self.js("pasar(6); pasar(2)")), 48)  # y en calma no baja de 24 por segundo

    def test_escondida_no_gasta(self):
        self.montar()
        self.assertLess(len(self.js("documento.hidden = true; pasar(5)")), 3)

    def test_la_mirada_llega_pronto_y_sin_tirones(self):
        self.montar()
        self.js("ojo.mirar(-900, 150); pasar(2)")
        camino = [x for _, (x, _) in self.js("ojo.mirar(1200, 150); pasar(1, pupila)")]
        self.assertGreater(camino[-1] - camino[0], 5)  # columnas
        self.assertLess(max(abs(b - a) for a, b in zip(camino, camino[1:])), 1.2)
        self.assertGreater(camino[35], camino[0] + (camino[-1] - camino[0]) * 0.8)  # a los seis décimas ya casi está

    def test_un_sobresalto_con_lugar_lanza_un_rayo_que_dura_un_momento(self):
        self.montar()
        self.assertEqual(self.js("ojo.sobresalto(0); rayos(2)"), [])
        rayos = self.js("ojo.sobresalto(0, 0.3); rayos(5)")
        self.assertGreater(len(rayos), 6)  # se le ve caer y apagarse, no aparecer y desaparecer
        self.assertLess(rayos[-1][0] - rayos[0][0], 0.8)
        for _, lugar in rayos:
            self.assertAlmostEqual(lugar, 0.3, delta=0.04)

    def test_un_sobresalto_no_deja_restos(self):
        """La señal rota corre trozos de la imagen. Después, cada casilla vuelve a ser de un solo color y en el borde no queda nada."""
        self.montar()
        rotas = """(() => { let rotas = 0; const igual = (a, b) => imagen[a] === imagen[b] && imagen[a + 1] === imagen[b + 1] && imagen[a + 2] === imagen[b + 2];
            for (let y = 0; y < ALTO; y++) for (let x = 0; x < anchura; x++) {
              const i = (y * anchura + x) * 4, fuera = y >= Math.floor(ALTO / 7) * 7;
              if (fuera ? imagen[i] + imagen[i + 1] + imagen[i + 2] : !igual(i, ((y - y % 7) * anchura + x - x % 4) * 4)) rotas++;
            }
            return rotas; })()"""
        self.assertGreater(max(n for _, n in self.js(f"ojo.sobresalto(1); pasar(0.2, () => {rotas})")), 100)
        self.assertEqual(self.js(f"pasar(1.5); {rotas}"), 0)

    def test_sin_nada_que_hacer_truena_de_vez_en_cuando(self):
        self.montar("calma")
        momentos = [m for m, _ in self.js("documento.hasFocus = () => false; rayos(60)")]
        truenos = [a for a, b in zip(momentos, [-9, *momentos]) if a - b > 2]
        self.assertTrue(2 <= len(truenos) <= 4, truenos)

    def test_trabajando_solo_truena_si_aparece_algo(self):
        self.montar()
        self.assertEqual(self.js("documento.hasFocus = () => false; rayos(45)"), [])

    def test_a_quien_no_quiere_movimiento_no_le_caen_rayos_ni_le_sale_la_entrada(self):
        self.montar("calma", quieto=True)
        self.assertEqual(self.js("ojo.sobresalto(1, 0.3); rayos(30)"), [])
        self.assertEqual(self.js("const pasos = []; ojo.presentar({ nombre: ['█'], alPaso: (cual) => pasos.push(cual) }); pasos"), ["entrada", "fin"])
        antes = self.js("pintadas")
        self.assertEqual(self.js("ojo.poner({ texto: 'otro' }); pasar(1); pintadas"), antes + 1)  # pero lo que cambia se ve


class Castigo(ConMotor):
    """Con un fallo crítico, el dios saca su arma y luego cae un rayo donde ha aparecido."""

    # Las casillas rojas de delante de la cara, donde solo puede estar el arma.
    ARMA = "(() => { let n = 0; casillas((x, y, rojo) => { if (rojo > 150 && Math.hypot(x, y) < HALO * 0.9) n++; }); return n; })"
    CAIDA = "(() => { let n = 0; casillas((x, y, rojo) => { if (rojo > 200 && Math.hypot(x - HALO * 0.98, y - HALO * 0.19) < HALO * 0.12) n++; }); return n; })"  # junto a la marca 0,28

    def castigar(self, dios, colores=CLAROS, quieto=False):
        self.setUp()
        self.js(navegador("trabajo", quieto, colores) + f"ojo.poner({{ dios: '{dios}' }}); pasar(5); 0")

    def test_cada_dios_saca_su_arma_y_no_deja_restos(self):
        for dios in self.js("Dioses.NOMBRES"):
            with self.subTest(dios):
                self.castigar(dios)
                antes = max(n for _, n in self.js(f"pasar(1, {self.ARMA})"))
                visto = [(m, *n) for m, n in self.js(f"ojo.castigar(0.28); pasar(3, () => [{self.ARMA}(), {self.CAIDA}()])")]
                empieza = visto[0][0]
                self.assertGreater(max(arma for m, arma, _ in visto if m < empieza + 0.45), antes + 60)
                cae = [m - empieza for m, _, caida in visto if caida > 3]
                self.assertTrue(len(cae) > 5 and 0.35 < cae[0] < 0.65, cae)  # el arma primero, y el rayo detrás
                self.assertLess(max(arma for m, arma, _ in visto if m > empieza + 2.4), antes + 20)

    def test_las_armas_son_distintas_y_caben_en_su_sitio(self):
        armas = self.js("Dioses.NOMBRES.map((dios) => Dioses[dios].golpe.arma)")
        self.assertEqual(len({json.dumps(arma) for arma in armas}), 7)
        for arma in armas:
            for espera, *puntos in arma:
                self.assertTrue(0 <= espera < 0.35 and len(puntos) == 4 and all(abs(p) <= 1.6 for p in puntos), arma)

    def test_solo_hay_un_fogonazo(self):
        self.castigar("zeus", TEMA)
        self.assertLessEqual(len(cambios_de_luz(self.js("ojo.castigar(0.3); pasar(2, luz)"))), 3)

    def test_quien_no_quiere_movimiento_no_lo_ve(self):
        self.castigar("kratos", quieto=True)
        self.assertEqual(self.js("ojo.castigar(0.3); rayos(5)"), [])


class Entrada(ConMotor):
    """Lo que se ve al abrir el programa: tormenta, rayos, Zeus que se forja, su ojo y el nombre. Ocupa la ventana entera y acaba en su sitio."""

    def presentar(self, hasta, colores=CLAROS):
        self.js(navegador("calma", colores=colores) + f"""
            const pasos = []; tela.clientWidth = 640;
            ojo.presentar({{ nombre: ["█▀▀ █▀█", "▀▀▀ ▀▀▀"], alPaso: (cual) => {{ pasos.push([cual, ahora / 1000]); if (cual === "fin") medir(ANCHO); }} }});
            pasar({hasta}); 0""")

    def test_cuenta_su_historia_en_orden_y_acaba_sola(self):
        self.presentar(8)
        pasos = self.js("pasos")
        self.assertEqual([cual for cual, _ in pasos], ["nubes", "rayo", "corona", "nombre", "lineas", "viaje", "entrada", "fin"])
        self.assertTrue(3 < pasos[6][1] < 4.5, pasos)  # cuando ya se puede usar
        self.assertLess(pasos[7][1], 5)

    def test_espera_a_la_musica_antes_de_coronarlo(self):
        """Todo cae a la vez: el rayo, el trueno y el primer acorde. Mientras no estén, sigue la tormenta."""
        self.js(navegador("calma") + """let lista = false; const pasos = []; ojo.presentar({ nombre: ["█▀▀"], espera: () => !lista, alPaso: (cual) => pasos.push([cual, ahora / 1000]) }); pasar(1.4); 0""")
        self.assertEqual([cual for cual, _ in self.js("pasos")], ["nubes", "rayo"])
        self.assertEqual(self.js("lista = true; pasar(0.1); pasos.at(-1)[0]"), "corona")
        self.assertAlmostEqual(self.js("pasar(1.3); pasos.at(-1)[1] - pasos.at(-2)[1]"), 1.1, delta=0.05)  # y desde ahí, a compás

    def test_al_llegar_a_su_sitio_resuena(self):
        """Con el último acorde sale una onda de él: las esquinas se encienden un momento."""
        self.presentar(4.46)
        luces = self.js("""pasar(1.6, () => { let suma = 0, n = 0; casillas((x, y, ...color) => { if (Math.hypot(x, y) > HALO * 1.06) { n++; suma += color[0] + color[1] + color[2]; } }); return suma / n; })""")
        al_llegar, luego = [max(luz for cuando, luz in luces if desde <= cuando < hasta) for desde, hasta in ((4.46, 4.8), (5.5, 6))]
        self.assertGreater(al_llegar, luego + 10)

    def test_se_puede_cortar(self):
        for cuando in (0.1, 1.5, 3):
            with self.subTest(cuando):
                self.setUp()
                self.presentar(cuando)
                self.js("ojo.saltar(); pasar(0.9); 0")
                pasos = self.js("pasos")
                self.assertEqual([cual for cual, _ in pasos][-2:], ["entrada", "fin"])
                self.assertLess(pasos[-2][1], cuando + 0.1)
                self.js("ojo.saltar(); pasar(2); 0")  # y otra vez no hace nada
                self.assertEqual(self.js("pasos"), pasos)
                self.assertIsNotNone(self.js("pupila()"))  # Zeus está, y con el ojo abierto

    def test_acaba_justo_donde_se_queda(self):
        """La última imagen a ventana entera y la primera en su sitio son, a la vista, la misma."""
        self.presentar(3)
        cambios = self.js("""(() => { const cambios = []; let antes = foto();
            pasar(2, () => { const esta = foto(); cambios.push([anchura, esta.reduce((suma, c, i) => suma + Math.abs(c - antes[i]), 0) / esta.length]); antes = esta; });
            return cambios; })()""")
        corte = [anchura for anchura, _ in cambios].index(320)
        self.assertLess(cambios[corte][1], 1.5 * max(cambio for _, cambio in cambios[corte - 6:corte]))

    def test_no_hay_mas_de_tres_fogonazos_en_un_segundo(self):
        """Más deprisa puede provocar crisis a quien tiene epilepsia fotosensible."""
        self.presentar(0, TEMA)
        giros = cambios_de_luz(self.js("pasar(6, luz)"))
        self.assertEqual([g for i, g in enumerate(giros[6:]) if g - giros[i] < 1], [], giros)


if __name__ == "__main__":
    unittest.main()
