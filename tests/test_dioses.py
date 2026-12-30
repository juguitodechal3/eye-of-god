"""El panteón: cada dios tiene su estatua, su ojo vivo, su tiempo y su golpe, y se puede cambiar de uno a otro sin cerrar nada."""

import json
import unittest
from math import hypot
from statistics import mean

from .test_arte import COLUMNAS, FILAS, FORMA, RADIO, TEMA, ConMotor, navegador

DIOSES = ("zeus", "kratos", "poseidon", "hades", "atenea", "odin", "anubis")
CENTRO = COLUMNAS / 2, FILAS / 2


class ConEstatuas(ConMotor):
    motor_comun = None  # aquí nada deja huella: basta con esculpirlos una vez

    def setUp(self):
        if ConEstatuas.motor_comun:
            self.motor = ConEstatuas.motor_comun
            return
        super().setUp()
        ConEstatuas.motor_comun = self.motor
        self.js(f"""const TEMA = {json.dumps(TEMA)}, tinte = Arte.tenir((nombre) => TEMA[nombre]), estatuas = {{}};
            const componer = (dios, cambios = {{}}, q = Arte.cuadro({COLUMNAS}, {FILAS}, {FORMA})) => Arte.componer(q, {{ lugar: {{ c: {CENTRO[0]}, f: {CENTRO[1]}, radio: {RADIO} }}, nube: estatuas[dios] ??= Arte.esculpir(dios), halo: 0, tiempo: 1, ...cambios }}, tinte); 0""")


class Rapidez(ConEstatuas):
    def test_una_imagen_de_cualquiera_se_compone_en_un_suspiro(self):
        for dios in DIOSES:
            with self.subTest(dios):
                mover = f"{{ const q = Arte.cuadro({COLUMNAS}, {FILAS}, {FORMA}); for (let i = 0; i < 12; i++) componer('{dios}', {{ halo: 1, lluvia: 1, tiempo: i / 60, giro: Math.sin(i / 6) * 0.4 }}, q); }} 0"
                self.assertLess(self.lo_que_cuesta(mover, 12), 0.013)


class Estatuas(ConEstatuas):
    def casillas(self, dios, **cambios):
        """Qué hay en cada casilla: qué es y su letra."""
        que, letras = self.js(f"(() => {{ const q = componer('{dios}', {json.dumps(cambios)}); return [Array.from(q.que), Array.from(q.letra)]; }})()")
        nombres = {n: nombre for nombre, n in self.js("Arte.QUE").items()}
        return {(i % COLUMNAS, i // COLUMNAS): (nombres[k], letra) for i, (k, letra) in enumerate(zip(que, letras)) if letra}

    def cuerpo(self, dios, **cambios):
        return {sitio for sitio, (que, _) in self.casillas(dios, **cambios).items() if que in ("figura", "corona", "ojo")}

    def test_estan_todos(self):
        self.assertEqual(self.js("Dioses.NOMBRES"), list(DIOSES))

    def test_cada_uno_cabe_en_el_halo_y_lo_llena(self):
        for dios in DIOSES:
            with self.subTest(dios):
                lejos = [hypot((c + 0.5 - CENTRO[0]) * FORMA, f + 0.5 - CENTRO[1]) / RADIO for c, f in self.cuerpo(dios)]
                self.assertLess(max(lejos), 0.86)  # el halo empieza en 0,85
                self.assertGreater(len(lejos), 2200)

    def test_cada_uno_tiene_un_solo_ojo_vivo_dentro_de_la_cara(self):
        for dios in DIOSES:
            for giro in (-0.4, 0, 0.4):
                with self.subTest(dios, giro=giro):
                    todas = self.casillas(dios, giro=giro)
                    ojo = [sitio for sitio, (que, _) in todas.items() if que == "ojo"]
                    self.assertGreater(len(ojo), 18)
                    c, f = mean(c for c, _ in ojo), mean(f for _, f in ojo)
                    self.assertLess(max(hypot((x - c) * FORMA, y - f) for x, y in ojo), RADIO * 0.16)  # es uno, no dos
                    lados = [(round(c + dx), round(f + dy)) for dx, dy in ((-16, 0), (16, 0), (0, -9), (0, 9))]
                    self.assertGreaterEqual(sum(any((x + i, y + j) in todas for i in (-2, 0, 2) for j in (-2, 0, 2)) for x, y in lados), 3, (c, f))

    def test_no_se_parecen(self):
        """Ni de lejos: la silueta de cada uno se aparta de las demás."""
        siluetas = {dios: self.cuerpo(dios) for dios in DIOSES}
        for i, uno in enumerate(DIOSES):
            for otro in DIOSES[i + 1:]:
                with self.subTest(uno, otro=otro):
                    a, b = siluetas[uno], siluetas[otro]
                    self.assertLess(len(a & b) / len(a | b), 0.90)

    def test_kratos_lleva_la_pintura_sobre_el_otro_ojo(self):
        pintura = [c for (c, f), (que, _) in self.casillas("kratos").items() if que == "corona" and abs(f - FILAS * 0.43) < 6]
        ojo = [c for (c, f), (que, _) in self.casillas("kratos").items() if que == "ojo"]
        self.assertGreater(len(pintura), 30)
        self.assertGreater(min(pintura), max(ojo))

    def test_ninguno_da_saltos_al_girar(self):
        for dios in DIOSES[1:]:
            with self.subTest(dios):
                pasos = self.js(f"""(() => {{ const q = Arte.cuadro({COLUMNAS}, {FILAS}, {FORMA}), pasos = []; let antes = null;
                    for (let i = 0; i <= 40; i++) {{
                      componer("{dios}", {{ giro: -0.14 + 0.28 * i / 40 }}, q);
                      if (antes) pasos.push(q.verde.reduce((suma, v, k) => suma + Math.abs(v - antes[k]), 0) / q.casillas);
                      antes = q.verde.slice();
                    }}
                    return pasos; }})()""")
                self.assertLess(max(pasos), 3 * mean(pasos))

    def test_cada_uno_trae_su_tiempo_y_su_golpe(self):
        climas = {dios: self.js(f"Dioses.{dios}.clima") for dios in DIOSES}
        self.assertEqual(len(set(climas.values())), len(DIOSES), climas)
        dibujos = {}
        for dios in DIOSES:
            with self.subTest(dios):
                cielo = {s: letra for s, (que, letra) in self.casillas(dios, lluvia=1, despejado=1, tiempo=7).items() if que == "lluvia"}
                self.assertTrue(120 < len(cielo) < COLUMNAS * FILAS * 0.45, len(cielo))
                rayo = {s: letra for s, (que, letra) in self.casillas(dios, rayos=[{"lugar": 0.2, "semilla": 3}]).items() if que == "rayo"}
                self.assertGreater(len(rayo), 60)
                dibujos[dios] = cielo, rayo
        for cual in (0, 1):
            self.assertEqual(len({json.dumps(sorted(d[cual].items())) for d in dibujos.values()}), len(DIOSES))

    def test_el_tiempo_se_mueve_poco_a_poco(self):
        """De una imagen a la siguiente cambia un poco: ni está quieto ni es ruido."""
        for dios in DIOSES:
            with self.subTest(dios):
                igual, luego = (set(self.casillas(dios, lluvia=1, despejado=1, tiempo=t).items()) for t in (7, 7 + 1 / 60))
                queda = len(igual & luego) / len(igual | luego)
                self.assertTrue(0.30 < queda, queda)
                self.assertNotEqual(set(self.casillas(dios, lluvia=1, despejado=1, tiempo=7.6).items()), igual)

    def test_se_puede_dibujar_con_otras_letras(self):
        griegas, cifras = (self.js(f"Array.from(Arte.ALFABETO).map((l, i) => {vale} ? i + 32 : 0).filter((n) => n)") for vale in ("/[α-ωΑ-Ω]/.test(l)", "/[01]/.test(l)"))
        for letras, propias, resto in (("griego", griegas, ".,:~+*#@|/\\-'"), ("binario", cifras, ".,:|/\\-~'")):
            with self.subTest(letras):
                usadas = [letra for que, letra in self.casillas("zeus", letras=letras).values() if que in ("figura", "corona")]
                self.assertGreater(sum(n in propias for n in usadas), len(usadas) * 0.35)
                self.assertEqual({n for n in usadas if n not in propias} - set(map(ord, resto)), set())


class Cambio(ConMotor):
    """Cambiar de dios con el programa abierto."""

    def test_el_nuevo_llega_con_un_golpe_y_el_viejo_no_se_queda(self):
        self.js(navegador("calma") + "pasar(4); const antes = foto(); 0")
        self.assertIsNotNone(self.js("pupila()"))
        self.js("ojo.poner({ dios: 'kratos' }); 0")
        self.assertGreater(len(self.js("rayos(2.5)")), 4)
        self.js("pasar(3); 0")
        self.assertIsNotNone(self.js("pupila()"))  # y con el ojo abierto
        distintas = self.js("(() => { const esta = foto(); return esta.filter((v, i) => Math.abs(v - antes[i]) > 40).length / esta.length; })()")
        self.assertGreater(distintas, 0.10)

    def test_avisa_cuando_cae_el_golpe_del_nuevo(self):
        """Para que el trueno suene con él y no antes: esculpirlo lleva un rato."""
        self.js(navegador("calma") + "pasar(4); 0")
        self.js("ojo.poner({ dios: 'kratos' }); 0")
        self.assertEqual(self.js("caidas"), 0)
        cae = self.js("(() => { for (let i = 0; i < 300; i++) { pasar(0.01); if (caidas) return [caidas, rayos(0.1).length > 0]; } return null; })()")
        self.assertEqual(cae, [1, True])
        self.assertEqual(self.js("pasar(5); caidas"), 1)

    def test_volver_a_poner_el_mismo_no_hace_nada(self):
        self.js(navegador("trabajo") + "pasar(4); 0")
        self.assertEqual(self.js("ojo.poner({ dios: 'zeus' }); rayos(3)"), [])

    def test_quien_no_quiere_movimiento_lo_ve_cambiado_y_ya(self):
        self.js(navegador("calma", quieto=True) + "pasar(1); const antes = foto(), n = pintadas; ojo.poner({ dios: 'hades' }); pasar(1); 0")
        self.assertEqual(self.js("pintadas - n"), 1)
        self.assertNotEqual(self.js("foto()"), self.js("antes"))

    def test_los_colores_se_cambian_en_marcha(self):
        self.js(navegador("trabajo") + "pasar(4); 0")
        self.js("COLORES['--iris'] = '#0000ff'; ojo.poner({ colores: 'kratos' }); pasar(1.5); 0")
        self.assertIsNone(self.js("pupila()"))  # ya no hay nada verde en la cara

    def test_con_la_tormenta_en_calma_no_truena_y_desatada_truena_mas(self):
        cuantos = {}
        for tormenta in ("calma", "normal", "desatada"):
            self.setUp()
            self.js(navegador("calma") + f"documento.hasFocus = () => false; ojo.poner({{ tormenta: '{tormenta}' }}); pasar(3); 0")
            momentos = [m for m, _ in self.js("rayos(60)")]
            cuantos[tormenta] = sum(a - b > 2 for a, b in zip(momentos, [-9, *momentos]))
        self.assertEqual(cuantos["calma"], 0)
        self.assertGreater(cuantos["desatada"], cuantos["normal"] + 1)

    def test_la_entrada_se_puede_ver_otra_vez(self):
        self.js(navegador("calma") + """pasar(6); const pasos = [], presentar = () => ojo.presentar({ nombre: ["█▀▀ █▀█", "▀▀▀ ▀▀▀"], alPaso: (cual) => pasos.push(cual) });
            presentar(); pasar(0.4); 0""")
        self.assertIsNone(self.js("pupila()"))  # empieza de cero: aún no hay nadie
        self.assertEqual(self.js("pasar(7); pasos"), ["nubes", "rayo", "corona", "nombre", "lineas", "viaje", "entrada", "fin"])
        self.assertIsNotNone(self.js("pupila()"))


if __name__ == "__main__":
    unittest.main()
