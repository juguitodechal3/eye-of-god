"use strict";
/* El sonido de la ventana: los truenos, y para cada dios una pieza y un golpe. No hay nada grabado ni copiado: la música es propia y todo se
   calcula aquí, a partir de números. Por eso siempre sale igual y se puede medir.

   Calcular una pieza lleva cerca de un segundo. Lo hace un hilo aparte (este mismo fichero, abierto como Worker): el dibujo no se para. */
const Sonido = (() => {
  const { sin, cos, tan, exp, sqrt, abs, min, max, floor, round, tanh, PI } = Math, VUELTA = 2 * PI;
  const TABLA = 2048, SENO = Float32Array.from({ length: TABLA + 1 }, (_, i) => sin(VUELTA * i / TABLA)); // los ciclos se leen de una tabla: es mucho más rápido
  const decibelios = (n) => 10 ** (n / 20), tono = (nota) => 440 * 2 ** ((nota - 69) / 12); // las notas, como en el MIDI: el 60 es el do central
  const suave = (x) => { x = min(1, max(0, x)); return x * x * (3 - 2 * x); };
  const azar = (semilla) => () => { // siempre la misma suerte
    semilla = semilla + 0x6D2B79F5 | 0;
    let t = Math.imul(semilla ^ semilla >>> 15, 1 | semilla);
    t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t;
    return ((t ^ t >>> 14) >>> 0) / 4294967296;
  };

  // ---- la mesa: donde se junta todo ----

  const mesa = (hz, segundos, semilla) => {
    const n = floor(hz * segundos), pistas = new Map();
    /* Cada instrumento toca en una de tres pistas, según lo lejos que esté: cuanto más lejos, más parte suya va a la sala. */
    const pista = (eco) => {
      const cual = eco < 0.5 ? 0.4 : eco < 0.75 ? 0.6 : 0.9;
      if (!pistas.has(cual)) pistas.set(cual, [new Float32Array(n), new Float32Array(n)]);
      return pistas.get(cual);
    };
    return { hz, n, pista, pistas, suerte: azar(semilla), hechas: new Map() };
  };
  const reparto = (lado) => { const giro = (max(-1, min(1, lado)) + 1) * PI / 4; return [cos(giro), sin(giro)]; }; // -1 izquierda, 1 derecha
  /* Pone una onda ya hecha en un momento. */
  const verter = (m, onda, t, vol, lado = 0, eco = 0.4) => {
    const [gi, gd] = reparto(lado), a = round(t * m.hz), fin = min(m.n, a + onda.length), [izquierda, derecha] = m.pista(eco);
    for (let p = max(0, a), k = p - a; p < fin; p++, k++) {
      const x = onda[k] * vol;
      izquierda[p] += x * gi;
      derecha[p] += x * gd;
    }
  };
  /* Junta las pistas: lo que se oye directo y lo que va a la sala. */
  const juntar = (m) => {
    const hojas = Array.from({ length: 4 }, () => new Float32Array(m.n));
    for (const [eco, ondas] of m.pistas) {
      ondas.forEach((onda, lado) => {
        const directo = hojas[lado], alEco = hojas[lado + 2];
        for (let i = 0; i < m.n; i++) { directo[i] += onda[i]; alEco[i] += onda[i] * eco; }
      });
    }
    [m.izquierda, m.derecha, m.ecoIzquierda, m.ecoDerecha] = hojas;
    return m;
  };
  /* La sala: ocho pasillos que se devuelven el sonido unos a otros, cada vez más flojo y más apagado. */
  const sala = (m, { dura, apaga, vol, espera = 0.024 }) => {
    const { hz, n, izquierda, derecha, ecoIzquierda, ecoDerecha } = m, k = hz / 44100;
    const largos = [1433, 1601, 1867, 2053, 2251, 2399, 2617, 2797].map((l) => round(l * k)), lineas = largos.map((l) => new Float32Array(l)), queda = largos.map((l) => 10 ** (-3 * l / (dura * hz)));
    const sitio = new Int32Array(8), turbio = new Float32Array(8), sale = new Float32Array(8), antes = round(espera * hz);
    const difusor = (largo, g) => { // embarra los golpes para que el eco no repiquetee
      const l = new Float32Array(round(largo * k)); let p = 0;
      return (x) => { const y = l[p], v = x - g * y; l[p] = v; if (++p === l.length) p = 0; return y + g * v; };
    };
    const a1 = difusor(142, 0.75), a2 = difusor(379, 0.62), b1 = difusor(107, 0.75), b2 = difusor(277, 0.62);
    for (let i = antes; i < n; i++) {
      const entraA = a2(a1(ecoIzquierda[i - antes])), entraB = b2(b1(ecoDerecha[i - antes]));
      let suma = 0;
      for (let j = 0; j < 8; j++) suma += sale[j] = lineas[j][sitio[j]];
      suma *= 0.25;
      for (let j = 0; j < 8; j++) {
        turbio[j] += (sale[j] - suma - turbio[j]) * (1 - apaga);
        lineas[j][sitio[j]] = turbio[j] * queda[j] + (j & 1 ? entraB : entraA) * 0.4;
        if (++sitio[j] === largos[j]) sitio[j] = 0;
      }
      izquierda[i] += vol * (sale[0] - sale[2] + sale[4] - sale[6]);
      derecha[i] += vol * (sale[1] - sale[3] + sale[5] - sale[7]);
    }
  };
  /* Deja la mezcla lista: sin lo que no se oye por grave, al volumen pedido (`nivel`, la media de los primeros segundos), sin pasar
     nunca del tope y apagándose en los últimos `baja` segundos. */
  const TECHO = 0.90;
  /* Más cuerpo abajo y menos filo arriba, como se oye una orquesta desde la butaca: `grave` y `agudo` dicen por cuánto. */
  const matizar = (onda, hz, grave, agudo) => {
    const a = 1 - exp(-VUELTA * 170 / hz), b = 1 - exp(-VUELTA * 1500 / hz);
    let hondo = 0, romo = 0;
    for (let i = 0; i < onda.length; i++) {
      const x = onda[i];
      hondo += (x - hondo) * a;
      romo += (x - romo) * b;
      onda[i] = romo + (x - romo) * agudo + hondo * (grave - 1);
    }
  };
  const acabar = (m, { nivel, baja, mide = 5 }) => {
    const { hz, n, izquierda: a, derecha: b } = m, corte = exp(-VUELTA * 26 / hz);
    let xa = 0, ya = 0, xb = 0, yb = 0, suma = 0;
    for (let i = 0; i < n; i++) {
      const va = a[i], vb = b[i];
      a[i] = ya = va - xa + corte * ya;
      b[i] = yb = vb - xb + corte * yb;
      xa = va;
      xb = vb;
      if (i < mide * hz) suma += ya * ya + yb * yb;
    }
    const gana = nivel / sqrt(suma / 2 / min(n, mide * hz)), freno = new Float32Array(n), entra = 1 / (0.004 * hz), suelta = 1 / (0.22 * hz), fin = baja * hz;
    for (let i = n - 1, g = 1; i >= 0; i--) { // hacia atrás: el freno llega antes que el golpe
      const p = max(abs(a[i]), abs(b[i])) * gana;
      freno[i] = g = min(1, g + entra, p > TECHO ? TECHO / p : 1);
    }
    for (let i = 0, g = 1; i < n; i++) {
      g = min(freno[i], g + suelta);
      const v = g * gana * min(1, i / 40) * suave((n - 1 - i) / fin);
      a[i] *= v;
      b[i] *= v;
    }
    return { izquierda: a, derecha: b };
  };

  // ---- los instrumentos ----

  /* Lo que se repite millones de veces va en funciones pequeñas: el navegador las compila enteras y tardan diez veces menos. */
  const lee = (T, izquierda, derecha, gi, gd, p, fin, fase, paso, fuerza, sube) => {
    for (; p < fin; p++) {
      fuerza += sube;
      fase += paso;
      if (fase >= TABLA) fase -= TABLA;
      const j = fase | 0, x0 = T[j], x = (x0 + (T[j + 1] - x0) * (fase - j)) * fuerza;
      izquierda[p] += x * gi;
      derecha[p] += x * gd;
    }
    return fase;
  };
  const leeDos = (T0, T1, abre, izquierda, derecha, gi, gd, p, fin, fase, paso, fuerza, sube) => { // a medio camino entre dos timbres
    for (; p < fin; p++) {
      fuerza += sube;
      fase += paso;
      if (fase >= TABLA) fase -= TABLA;
      const j = fase | 0, r = fase - j, x0 = T0[j], x1 = T1[j], y = x0 + (T0[j + 1] - x0) * r, x = (y + (x1 + (T1[j + 1] - x1) * r - y) * abre) * fuerza;
      izquierda[p] += x * gi;
      derecha[p] += x * gd;
    }
    return fase;
  };
  const sopla = (e, izquierda, derecha, gi, gd, p, fin, paso, sube, abre, claro) => { // una onda que se mueve a sí misma: de ahí sale el brillo del metal
    let [fase, turbio, fuerza, indice] = e;
    for (; p < fin; p++) {
      fuerza += sube;
      indice += abre;
      fase += paso;
      if (fase >= TABLA) fase -= TABLA;
      const j = fase | 0, g = fase + indice * (SENO[j] + (SENO[j + 1] - SENO[j]) * (fase - j)) + 8 * TABLA, h = g | 0, i = h & TABLA - 1;
      turbio += (SENO[i] + (SENO[i + 1] - SENO[i]) * (g - h) - turbio) * claro;
      izquierda[p] += turbio * fuerza * gi;
      derecha[p] += turbio * fuerza * gd;
    }
    e[0] = fase; e[1] = turbio; e[2] = fuerza; e[3] = indice;
  };

  /* Un ciclo de la onda, con los armónicos que diga `timbre`: cuánta fuerza tiene cada frecuencia. */
  const tabla = (m, nota, timbre) => {
    const clave = `${nota} ${timbre.nombre ?? timbre.name}`;
    if (m.hechas.has(clave)) return m.hechas.get(clave);
    const f = tono(nota), onda = new Float32Array(TABLA + 1), tope = min(TABLA / 4, floor(min(m.hz * 0.45, 8200) / f));
    let energia = 0;
    for (let n = 1; n <= tope; n++) {
      const fuerza = timbre(n * f, n, f);
      if (fuerza < 0.0025) continue;
      energia += fuerza * fuerza / 2;
      for (let i = 0, fase = floor(m.suerte() * TABLA); i < TABLA; i++, fase = fase + n & TABLA - 1) onda[i] += fuerza * SENO[fase];
    }
    const k = 1 / sqrt(energia);
    for (let i = 0; i < TABLA; i++) onda[i] *= k;
    onda[TABLA] = onda[0];
    m.hechas.set(clave, onda);
    return onda;
  };
  /* Varios que dan la misma nota, cada uno con su afinación, su vibrato y su sitio: así suena a muchos y no a uno. Pasan del timbre
     `de` al timbre `a` mientras dura la nota. `muere`: si no se sostiene, lo que tarda en irse. */
  const grupo = (m, { t, dura, nota, de, a = de, vol, cuantos = 4, ataque = 0.18, cae = 0.4, vibra = 20, desafina = 8, lado = 0, ancho = 0.8, eco = 0.6, hincha = 0.25, muere = 99 }) => {
    const { hz, suerte } = m, [izquierda, derecha] = m.pista(eco), T0 = tabla(m, nota, de), T1 = tabla(m, nota, a), B = 64;
    for (let k = 0; k < cuantos; k++) {
      const [gi, gd] = reparto(lado + ancho * (cuantos > 1 ? 2 * k / (cuantos - 1) - 1 : 0) * (0.8 + 0.4 * suerte())), entra = ataque * (0.8 + 0.4 * suerte());
      const base = tono(nota) * TABLA / hz * 2 ** ((suerte() * 2 - 1) * desafina / 1200), prisa = VUELTA * (4.9 + 1.1 * suerte()), hondo = vibra * (0.7 + 0.6 * suerte()) * 0.000578, ido = suerte() * VUELTA;
      const v = vol / sqrt(cuantos), desde = round((t + 0.022 * suerte()) * hz), n = min(m.n - desde, floor((dura + cae * 2.2) * hz));
      let fase = suerte() * TABLA, fuerza = 0;
      for (let b = 0; b < n; b += B) {
        const s = (b + B) / hz, sale = s < dura ? 1 : exp((dura - s) / (cae * 0.45)), meta = v * suave(s / entra) * (1 - hincha + hincha * sin(PI * min(1, s / dura))) * exp(-max(0, s - entra) / muere) * sale * (b + B >= n ? 0 : 1);
        const paso = base * (1 + hondo * suave((s - 0.12) / 0.5) * sin(prisa * s + ido)), abre = suave(s / (dura * 0.6)), sube = (meta - fuerza) / B, fin = min(desde + b + B, desde + n);
        fase = abre === 1 || T0 === T1 ? lee(T1, izquierda, derecha, gi, gd, desde + b, fin, fase, paso, fuerza, sube) : leeDos(T0, T1, abre, izquierda, derecha, gi, gd, desde + b, fin, fase, paso, fuerza, sube);
        fuerza = meta;
      }
    }
  };
  /* Lo que hace que una voz diga «a» y no «o»: las frecuencias que refuerza la boca, con su fuerza en decibelios y su anchura. */
  const BOCAS = {
    bajo: { a: [[600, 0, 60], [1040, -7, 70], [2250, -9, 110], [2450, -9, 120], [2750, -20, 130]], o: [[400, 0, 45], [750, -11, 80], [2400, -21, 100], [2600, -20, 120]], u: [[350, 0, 45], [600, -20, 80], [2400, -32, 100], [2675, -28, 120]] },
    tenor: { a: [[650, 0, 80], [1080, -6, 90], [2650, -7, 120], [2900, -8, 130], [3250, -22, 140]], o: [[400, 0, 70], [800, -10, 80], [2600, -12, 100], [2800, -12, 130]], u: [[350, 0, 45], [600, -20, 60], [2700, -17, 100], [2900, -14, 120]] },
    alto: { a: [[800, 0, 80], [1150, -4, 90], [2800, -20, 120], [3500, -36, 130]], o: [[450, 0, 70], [800, -9, 80], [2830, -16, 100], [3500, -28, 130]], u: [[325, 0, 60], [700, -12, 70], [2530, -30, 170]] },
    soprano: { a: [[800, 0, 80], [1150, -6, 90], [2900, -24, 120], [3900, -20, 130]], o: [[450, 0, 60], [800, -11, 80], [2830, -22, 100], [3800, -22, 120]], u: [[325, 0, 60], [700, -16, 70], [2700, -35, 170]] },
  };
  const boca = (nota, vocal) => {
    const quien = nota < 50 ? "bajo" : nota < 60 ? "tenor" : nota < 69 ? "alto" : "soprano", formantes = BOCAS[quien][vocal];
    const timbre = (f, n, f0) => formantes.reduce((suma, [centro, db, ancho], i) => suma + decibelios(db) / sqrt(1 + ((f - (i ? centro : max(centro, f0))) / (ancho * 1.1)) ** 2), 0);
    timbre.nombre = quien + vocal;
    return timbre;
  };
  const ARCO = (f, n) => (1 / n) * (1 + 0.8 * exp(-(((f - 480) / 260) ** 2))) / (1 + (f / 2600) ** 2);
  const TUBOS = (f, n) => ({ 1: 1, 2: 0.75, 3: 0.42, 4: 0.5, 6: 0.22, 8: 0.26, 12: 0.08, 16: 0.10 }[n] ?? 0);
  const CANA = (f, n) => ({ 1: 1, 2: 0.42, 3: 0.30, 4: 0.10, 5: 0.07, 6: 0.03 }[n] ?? 0);
  const garganta = (canta) => { // la nota de abajo y, encima, un silbido
    const timbre = (f, n) => exp(-(((f - 260) / 190) ** 2)) + 0.10 / n + 0.9 * exp(-(((f - canta) / 75) ** 2));
    timbre.nombre = `garganta ${canta}`;
    return timbre;
  };

  /* Trompas y trombones: cuanto más fuerte soplan, más brillan. */
  const metal = (m, { t, dura, nota, vol, cuantos = 2, brillo = 2.4, ataque = 0.07, cae = 0.22, lado = 0, ancho = 0.35, eco = 0.6, arrastra = -0.5, muere = 99 }) => {
    const { hz, suerte } = m, [izquierda, derecha] = m.pista(eco), f = tono(nota), B = 32, claro = 1 - exp(-VUELTA * min(5200, 900 + f * 5) / hz), GIRO = TABLA / VUELTA, e = new Float64Array(4);
    for (let k = 0; k < cuantos; k++) {
      const [gi, gd] = reparto(lado + ancho * (cuantos > 1 ? 2 * k / (cuantos - 1) - 1 : 0)), a = round((t + 0.018 * suerte()) * hz), n = min(m.n - a, floor((dura + cae * 2.5) * hz)), afina = f * TABLA / hz * 2 ** ((suerte() * 2 - 1) * 6 / 1200), ido = suerte() * VUELTA, v = vol / sqrt(cuantos);
      e.set([suerte() * TABLA, 0, 0, 0.35 * GIRO]); // por dónde va el ciclo, lo ya apagado, la fuerza y el brillo
      for (let b = 0; b < n; b += B) {
        const s = (b + B) / hz, meta = suave(s / ataque) * (0.82 + 0.18 * exp(-s / 0.25)) * exp(-max(0, s - ataque) / muere) * (s < dura ? 1 : exp((dura - s) / (cae * 0.5))) * (b + B >= n ? 0 : 1);
        const paso = afina * 2 ** (arrastra * exp(-s / 0.035) / 12) * (1 + 0.003 * suave((s - 0.3) / 0.5) * sin(30 * s + ido)), sube = (meta - e[2]) / B, abre = ((0.35 + brillo * meta ** 1.7) * GIRO - e[3]) / B;
        sopla(e, izquierda, derecha, gi * v, gd * v, a + b, min(a + b + B, a + n), paso, sube, abre, claro);
      }
    }
  };
  /* Una cuerda pulsada: un ruido que da vueltas por una cuerda y en cada una pierde un poco de brillo. */
  const pulsada = (m, { t, nota, vol, dura = 2.4, blanda = 0.45, lado = 0, eco = 0.45 }) => {
    const clave = `cuerda ${nota} ${dura} ${blanda}`;
    if (!m.hechas.has(clave)) {
      const { hz, suerte } = m, f = tono(nota), vuelta = hz / f - 0.5, N = floor(vuelta), resto = vuelta - N, c = (1 - resto) / (1 + resto), n = floor(hz * dura * 1.05), queda = 10 ** (-3 / (f * dura));
      const lazo = new Float32Array(N), onda = new Float32Array(n), pua = round(N * 0.19);
      let previo = 0, media = 0;
      for (let i = 0; i < N; i++) { previo += (suerte() * 2 - 1 - previo) * (1 - blanda); lazo[i] = previo; media += previo / N; }
      const cruda = lazo.map((x) => x - media);
      for (let i = 0; i < N; i++) lazo[i] = cruda[i] - 0.8 * cruda[(i - pua + N) % N];
      let x1 = 0, ya = 0, xa = 0, mayor = 0;
      for (let i = 0, p = 0; i < n; i++) {
        const x = lazo[p], medio = (x + x1) * 0.5 * queda, y = c * medio + xa - c * ya;
        x1 = x; xa = medio; ya = y;
        lazo[p] = y;
        if (++p === N) p = 0;
        onda[i] = x * min(1, (n - i) / (hz * 0.08));
        mayor = max(mayor, abs(x));
      }
      for (let i = 0; i < n; i++) onda[i] /= mayor;
      m.hechas.set(clave, onda);
    }
    verter(m, m.hechas.get(clave), t, vol, lado, eco);
  };
  /* Lo que se golpea: parches, bronce y hierro. Cada `modo` es una frecuencia propia, su fuerza y lo que tarda en apagarse; `roce`, el
     ruido del golpe: fuerza, hasta qué frecuencia y cuánto dura. */
  const GOLPES = {
    timbal: { modos: [[1, 1, 2.4], [1.504, 0.75, 1.9], [1.742, 0.4, 1.1], [2, 0.45, 1.1], [2.245, 0.25, 0.8], [2.494, 0.2, 0.7]], roce: [0.7, 700, 0.03] },
    tambor: { modos: [[1, 1, 0.55], [1.59, 0.6, 0.35], [2.14, 0.35, 0.25], [2.65, 0.2, 0.18]], roce: [1.1, 1800, 0.022] },
    seco: { modos: [[1, 0.6, 0.12], [1.9, 0.6, 0.10], [3.1, 0.5, 0.08], [4.7, 0.35, 0.06]], roce: [1.6, 6000, 0.012] },
    campana: { modos: [[0.5, 0.6, 7], [1, 1, 5], [1.183, 0.55, 3.8], [1.506, 0.4, 3], [2, 0.65, 2.6], [2.514, 0.25, 1.8], [2.662, 0.2, 1.6], [3.011, 0.22, 1.2], [4.166, 0.12, 0.8], [5.433, 0.07, 0.5]], roce: [0.25, 5000, 0.01] },
    cristal: { modos: [[1, 1, 2.6], [2.756, 0.4, 1.2], [5.404, 0.16, 0.5]], roce: [0.05, 6000, 0.004] },
    cadena: { modos: [[1, 0.5, 0.35], [1.37, 0.6, 0.30], [1.83, 0.5, 0.34], [2.41, 0.6, 0.22], [3.17, 0.45, 0.2], [4.05, 0.4, 0.14]], roce: [1.0, 9000, 0.02] },
  };
  const golpe = (m, cual, { t, nota, vol, lado = 0, eco = 0.4 }) => {
    const clave = `${cual} ${nota}`;
    if (!m.hechas.has(clave)) {
      const { hz, suerte } = m, f = tono(nota), { modos, roce: [ruido, corte, roza] } = GOLPES[cual], n = floor(hz * min(6, max(...modos.map(([, , dura]) => dura)) * 1.1)), onda = new Float32Array(n);
      for (const [veces, fuerza, dura] of modos) {
        if (veces * f > hz * 0.42) continue;
        const w = VUELTA * veces * f / hz, r = 10 ** (-3 / (dura * hz)), c = 2 * r * cos(w), r2 = r * r;
        let y1 = 0, y2 = -fuerza * sin(w) / r;
        for (let i = 0; i < n; i++) { const y = c * y1 - r2 * y2; y2 = y1; y1 = y; onda[i] += y; }
      }
      let turbio = 0, mayor = 0;
      const k = 1 - exp(-VUELTA * corte / hz);
      for (let i = 0; i < n; i++) {
        if (i < hz * roza * 8) { turbio += (suerte() * 2 - 1 - turbio) * k; onda[i] += ruido * turbio * exp(-i / (hz * roza)); }
        onda[i] *= min(1, i / 24) * min(1, (n - i) / (hz * 0.05));
        mayor = max(mayor, abs(onda[i]));
      }
      for (let i = 0; i < n; i++) onda[i] /= mayor;
      m.hechas.set(clave, onda);
    }
    verter(m, m.hechas.get(clave), t, vol, lado, eco);
  };
  /* El bombo: un parche tan grande que baja de tono al soltarse. */
  const bombo = (m, { t, vol, nota = 31, lado = 0, eco = 0.35 }) => {
    const clave = `bombo ${nota}`;
    if (!m.hechas.has(clave)) {
      const { hz, suerte } = m, n = floor(hz * 1.5), onda = new Float32Array(n), f = tono(nota);
      let fase = 0, turbio = 0;
      for (let i = 0; i < n; i++) {
        const s = i / hz;
        fase += VUELTA / hz * f * (1 + 1.5 * exp(-s / 0.028));
        turbio += (suerte() * 2 - 1 - turbio) * 0.10;
        onda[i] = tanh(1.6 * (sin(fase) * exp(-s / 0.30) + 1.3 * turbio * exp(-s / 0.022))) * min(1, i / 30) * min(1, (n - i) / 2000);
      }
      m.hechas.set(clave, onda);
    }
    verter(m, m.hechas.get(clave), t, vol, lado, eco);
  };
  /* Ruido con un color: viento, olas, susurros y platos. `forma(s)` dice su fuerza y `corre(s)` su frecuencia en cada momento. */
  const soplo = (m, { t, dura, vol, forma, corre, q = 1.2, lado = () => 0, eco = 0.4 }) => {
    const { hz, suerte } = m, [izquierda, derecha] = m.pista(eco), a = max(0, round(t * hz)), n = min(m.n - a, floor(dura * hz)), k = 1 / q, B = 32;
    let bajo = 0, banda = 0, fuerza = 0; // el filtro aguanta cualquier frecuencia sin desbocarse
    for (let b = 0; b < n; b += B) {
      const s = b / hz, g = tan(PI * min(0.42, corre(s) / hz)), a1 = 1 / (1 + g * (g + k)), meta = vol * forma(s), sube = (meta - fuerza) / B, [gi, gd] = reparto(lado(s));
      for (let p = a + b, fin = min(p + B, a + n); p < fin; p++) {
        const v = a1 * (banda + g * (suerte() * 2 - 1 - bajo));
        bajo += 2 * g * v;
        banda = 2 * v - banda;
        fuerza += sube;
        const x = v * fuerza;
        izquierda[p] += x * gi;
        derecha[p] += x * gd;
      }
    }
  };
  const plato = (m, t, vol) => {
    for (const [f, dura, fuerza, lado] of [[5200, 1.5, 0.5, -0.35], [8200, 0.9, 0.5, 0.35], [3300, 2.2, 0.28, 0.1]]) soplo(m, { t, dura: dura * 2, vol: vol * fuerza, q: 0.8, corre: () => f, forma: (s) => min(1, s / 0.004) * exp(-s / (dura * 0.42)) * min(1, (dura * 2 - s) * 6), lado: () => lado });
  };
  const crece = (m, desde, hasta, vol) => soplo(m, { t: desde, dura: hasta - desde + 0.12, vol, q: 0.7, corre: (s) => 2600 + 3800 * s / (hasta - desde), forma: (s) => (s < hasta - desde ? (s / (hasta - desde)) ** 3 : exp((hasta - desde - s) / 0.03)), lado: (s) => 0.5 * sin(s * 5) });

  // ---- los truenos ----

  /* Un rayo es un canal de kilómetros que se quiebra a cada paso. Todo él estalla a la vez, pero cada trozo está a una distancia
     distinta de quien escucha: por eso primero llega un chasquido y después, durante segundos, lo demás retumba. */
  const TRUENOS = {
    lejos: { cerca: 2600, dura: 4.6, corta: [620, 230], rasga: 0, hunde: 0, nivel: 0.075, asoma: 0.5, semilla: 11 },
    cerca: { cerca: 130, dura: 4.4, corta: [6500, 430], rasga: 0.55, hunde: 0.35, nivel: 0.16, asoma: 0, semilla: 23 },
    encima: { cerca: 62, dura: 5.6, corta: [9500, 420], rasga: 0.8, hunde: 0.4, nivel: 0.20, asoma: 0, semilla: 5 },
    aviso: { cerca: 150, dura: 2.6, corta: [5200, 400], rasga: 0.4, hunde: 0.4, nivel: 0.13, asoma: 0, semilla: 37 },
  };
  const trueno = (cual, hz) => {
    const { cerca, dura, corta, rasga, hunde, nivel, asoma, semilla } = TRUENOS[cual], m = mesa(hz, dura, semilla), { suerte, n } = m;
    const lados = [0, 1].map(() => ({ salto: new Float32Array(n + 2), cuesta: new Float32Array(n + 2) }));
    /* La onda de choque de un trozo: sube de golpe, baja en línea recta y vuelve de golpe. Se apuntan los saltos y las cuestas; luego se suman. */
    const estallido = (cuando, fuerza, ms, lado) => {
      const a = cuando * hz, largo = max(4, ms / 1000 * hz), i = floor(a), r = a - i, j = floor(a + largo), q = a + largo - j;
      if (i < 0 || j + 1 >= n) return;
      reparto(lado).forEach((g, k) => {
        const { salto, cuesta } = lados[k], x = fuerza * g;
        salto[i] += x * (1 - r); salto[i + 1] += x * r;
        salto[j] += x * (1 - q); salto[j + 1] += x * q;
        const baja = 2 * x / largo;
        cuesta[i] -= baja * (1 - r); cuesta[i + 1] -= baja * r;
        cuesta[j] += baja * (1 - q); cuesta[j + 1] += baja * q;
      });
    };
    const PASO = 5;
    const canal = (x, y, z, sube, tumba, pasos, fuerza) => { // en metros; quien escucha está en el cero
      let dx = 0, dy = sube, dz = 0;
      for (let k = 0; k < pasos; k++) {
        dx = dx * 0.72 + (suerte() - 0.5) * 1.5 + tumba * 0.10;
        dy = dy * 0.72 + (suerte() - 0.5) * 1.3 + (y < 700 ? sube * 0.28 : 0);
        dz = dz * 0.72 + (suerte() - 0.5) * 1.5 + 0.05;
        const l = sqrt(dx * dx + dy * dy + dz * dz) || 1;
        x += dx / l * PASO; y = max(2, y + dy / l * PASO); z += dz / l * PASO;
        const r = sqrt(x * x + y * y + z * z), deCara = abs(dx * x + dy * y + dz * z) / (l * r);
        estallido((r - cerca) / 343 + 0.012, fuerza * (0.35 + suerte()) * (1.15 - deCara) * (cerca / r) ** 0.85, 2.2 + r / 260, x / r * 0.9);
      }
    };
    canal(cerca * 0.35, 2, cerca * 0.94, 1, 0.5, 620, 1);
    for (let k = 0; k < 5; k++) canal(cerca * (0.5 - suerte()), 60 + 90 * k, cerca * (0.95 + 0.25 * suerte()), 0.4 * (suerte() - 0.3), suerte() < 0.5 ? -1.4 : 1.4, 90, 0.7);
    for (let k = 0; k < 90 * rasga; k++) { const s = suerte() ** 1.6; estallido(0.008 + 0.11 * s, rasga * 2.2 * (0.3 + suerte()) * exp(-s * 1.4), 0.25 + 0.5 * suerte(), suerte() * 1.6 - 0.8); } // el aire que se rasga
    const [izquierda, derecha] = m.pista(0.9);
    [izquierda, derecha].forEach((onda, k) => {
      const { salto, cuesta } = lados[k];
      let y = 0, pendiente = 0, t1 = 0, t2 = 0;
      for (let i = 0; i < n; i++) {
        const s = i / hz, corte = corta[1] + (corta[0] - corta[1]) * exp(-s / 0.26), c = 1 - exp(-VUELTA * corte / hz); // lo que llega tarde viene de lejos, y sin agudos
        y = (y + salto[i] + pendiente) * 0.9992;
        pendiente += cuesta[i];
        t1 += (y - t1) * c;
        t2 += (t1 - t2) * c;
        onda[i] = t2;
      }
    });
    if (hunde) { // el golpe en el pecho
      let fase = 0;
      for (let i = 0; i < n; i++) {
        const s = i / hz;
        fase += VUELTA / hz * (34 + 40 * exp(-s / 0.16));
        const x = 1.25 * hunde * sin(fase) * min(1, s / 0.010) * exp(-s / 0.42);
        izquierda[i] += x;
        derecha[i] += x;
      }
    }
    for (let i = 0; i < n; i++) {
      const v = asoma ? suave(i / hz / asoma) : 0.62 + 0.95 * exp(-i / hz / 0.10); // o se acerca, o estalla
      izquierda[i] = tanh(izquierda[i] * 0.42) * v;
      derecha[i] = tanh(derecha[i] * 0.42) * v;
    }
    sala(juntar(m), { dura: 3.6, apaga: 0.72, vol: 0.55, espera: 0.05 });
    return acabar(m, { nivel, baja: dura * 0.45, mide: 1.5 });
  };

  // ---- la música ----

  /* Un pulso cada 0,55 segundos y un acorde cada dos. La cuenta empieza cuando el rayo enciende la corona: el segundo acorde cae con el
     nombre y el cuarto, cuando el dios llega a su sitio. */
  const PULSO = 0.55, DURA = 8.8;
  const orquesta = (m) => {
    /* Cada acorde, con su fuerza: el primero golpea, los de en medio dejan sitio y el último es el más alto. Ese ya no se sostiene: se va. */
    const en = (pulso) => pulso * PULSO, MATICES = [1, 0.76, 0.90, 1.18], alFinal = (b) => (b >= 6 ? { muere: 1.7, cae: 1.1 } : {});
    const todos = (acordes, hacer) => acordes.forEach((notas, i) => hacer(notas, { t: en(i * 2), dura: en(i === 3 ? 5.2 : 2), ...alFinal(i * 2) }, MATICES[i]));
    const grave = (nota) => (nota < 34 ? 0.62 : 1); // lo muy grave se siente más de lo que se oye
    return {
      en,
      coro(acordes, { de = "o", a = "a", vol = 0.10, ...mas } = {}) {
        todos(acordes, (notas, cuando, fuerza) => notas.forEach((nota) => grupo(m, { nota, de: boca(nota, de), a: boca(nota, a), vol: vol * fuerza * (nota > 74 ? 0.6 : 1), ...mas, ...cuando })));
      },
      grito(b, notas, vol) { // «¡ha!»
        notas.forEach((nota) => grupo(m, { t: en(b), dura: 0.13, nota, de: boca(nota, "a"), a: boca(nota, "o"), vol, cuantos: 6, ataque: 0.012, cae: 0.16, vibra: 0, desafina: 16, hincha: 0, eco: 0.5 }));
        soplo(m, { t: en(b) - 0.02, dura: 0.16, vol: vol * 1.3, q: 1.1, corre: () => 1500, forma: (s) => min(1, s / 0.012) * exp(-s / 0.04), eco: 0.6 });
      },
      cuerdas(acordes, vol = 0.07, mas = {}) { todos(acordes, (notas, cuando, fuerza) => notas.forEach((nota) => grupo(m, { nota, de: ARCO, vol: vol * fuerza * grave(nota), cuantos: 3, ataque: 0.16, vibra: 14, desafina: 11, eco: 0.45, ...mas, ...cuando }))); },
      sostiene(b, dura, nota, timbre, vol, mas = {}) { grupo(m, { t: en(b), dura: en(dura), nota, de: timbre, vol, ...mas, ...alFinal(b) }); },
      trompas(frase, vol = 0.12, mas = {}) { frase.forEach(([b, dura, nota, fuerza = 1]) => metal(m, { t: en(b), dura: en(dura) - 0.04, nota, vol: vol * fuerza * grave(nota), ...mas, ...alFinal(b) })); },
      arpegio(b, notas, paso, vol = 0.12, mas = {}) { notas.forEach((nota, i) => nota && pulsada(m, { t: en(b + i * paso) + 0.006 * m.suerte(), nota, vol: vol * (0.8 + 0.35 * m.suerte()) * (i ? 1 : 1.15), lado: 0.5 * sin(i * 0.9 + b), ...mas })); },
      golpes(cual, lista, nota, vol, mas = {}) { lista.forEach(([b, fuerza = 1, otra = nota]) => golpe(m, cual, { t: en(b), nota: otra, vol: vol * fuerza, ...mas })); },
      bombo(lista, vol, mas = {}) { lista.forEach(([b, fuerza = 1]) => bombo(m, { t: en(b), vol: vol * fuerza, ...mas })); },
      redoble(desde, hasta, nota, vol) { for (let b = desde, n = 0; b < hasta - 0.05; b += 0.125, n++) golpe(m, "timbal", { t: en(b), nota, vol: vol * (0.18 + 0.82 * ((b - desde) / (hasta - desde)) ** 1.6), lado: n % 2 ? 0.2 : -0.2 }); },
      plato(b, vol) { plato(m, en(b), vol); },
      crece(desde, hasta, vol) { crece(m, en(desde), en(hasta), vol); },
      soplo(mas) { soplo(m, mas); },
    };
  };
  const PIEZAS = {
    zeus: { // re mixolidio: el himno. Coro, trompas, lira y timbales
      acordes: [[50, 57, 62, 66, 69, 74], [48, 55, 60, 64, 67, 76], [43, 55, 59, 62, 67, 79], [50, 57, 62, 66, 69, 74, 81]],
      toca(o, acordes) {
        o.coro(acordes, { vol: 0.088 });
        o.cuerdas(acordes.map((a, i) => [[26, 38], [24, 36], [31, 43], [26, 38]][i].concat(a.slice(0, 4))), 0.075);
        o.trompas([[0, 1, 62], [1, 0.5, 69], [1.5, 0.5, 71], [2, 1.5, 72], [3.5, 0.5, 71], [4, 1, 74], [5, 0.5, 72], [5.5, 0.5, 71], [6, 3.4, 69]], 0.22);
        o.trompas([[0, 1.7, 50], [0, 1.7, 57], [6, 3.2, 50, 1.1], [6, 3.2, 54, 0.8], [6, 3.2, 57, 0.9]], 0.13, { brillo: 3 });
        o.arpegio(2, [60, 64, 67, 72, 76, 79, 76, 72], 0.25, 0.29);
        o.arpegio(4, [59, 62, 67, 71, 74, 79, 74, 71], 0.25, 0.29);
        o.arpegio(6, [62, 66, 69, 74, 78, 81, 86], 0.25, 0.31);
        o.arpegio(8.5, [81, 0, 78, 0, 74, 0, 0, 69, 0, 0, 62], 0.5, 0.22);
        o.golpes("timbal", [[0, 1], [1.5, 0.45], [1.75, 0.55], [2, 0.8, 36], [3.5, 0.45, 36], [4, 0.85, 43], [6, 1]], 38, 0.38);
        o.redoble(5, 6, 45, 0.24);
        o.bombo([[0], [2, 0.5], [4, 0.6], [6]], 0.40);
        o.plato(0, 0.20); o.crece(4.4, 6, 0.16); o.plato(6, 0.24);
      },
      pega(o) { // timbales, trompas y un plato
        o.golpes("timbal", [[0, 1], [0.3, 0.7], [0.8, 1.1, 45]], 38, 0.5); o.bombo([[0.8]], 0.4); o.plato(0, 0.3);
        o.trompas([[0, 0.7, 62], [0, 0.7, 57, 0.8], [0, 0.7, 50], [0.8, 1.4, 69], [0.8, 1.4, 62], [0.8, 1.4, 54, 0.9]], 0.22, { brillo: 3, ataque: 0.03 });
      },
    },
    kratos: { // do menor: la guerra. Tambores, gritos, trombones y cadenas
      acordes: [[36, 43, 48, 51, 55], [32, 44, 48, 51, 56], [37, 44, 49, 53, 56], [36, 43, 48, 51, 55, 60]],
      toca(o, acordes) {
        o.coro(acordes, { de: "u", a: "o", vol: 0.082, vibra: 12 });
        o.cuerdas([[24, 36, 43], [20, 32, 44], [25, 37, 44], [24, 36, 43, 48]], 0.095);
        for (const [b, v] of [[0, 1], [1, 0.6], [2, 0.9], [3, 0.6], [4, 0.9], [4.5, 0.6], [5, 0.7], [5.5, 0.8], [6, 1.1]]) o.grito(b, b < 2 || b >= 6 ? [36, 43, 48] : b < 4 ? [32, 44, 48] : [37, 44, 49], 0.15 * v);
        o.trompas([[0, 1.8, 24], [0, 1.8, 36], [0, 1.8, 43, 0.7], [2, 1.8, 32], [2, 1.8, 44, 0.7], [4, 1.8, 37], [4, 1.8, 44, 0.7], [6, 3.4, 24], [6, 3.4, 36], [6, 3.4, 43, 0.7]], 0.19, { brillo: 4.6, ataque: 0.05, cuantos: 3, ancho: 0.6 });
        o.trompas([[0, 1.5, 55], [1.5, 0.5, 56], [2, 1.5, 63], [3.5, 0.5, 60], [4, 1, 65], [5, 0.5, 63], [5.5, 0.5, 61], [6, 3.2, 60]], 0.17, { brillo: 2 });
        o.bombo([[0, 1.1], [0.75, 0.6], [1.5, 0.7], [2, 1], [2.75, 0.6], [3.5, 0.7], [4, 1], [4.5, 0.6], [5, 0.7], [5.25, 0.7], [5.5, 0.8], [5.75, 0.9], [6, 1.2], [7.5, 0.4], [9, 0.3]], 0.42);
        o.golpes("tambor", [[0.5, 0.6], [1, 0.8], [1.25, 0.5], [2.5, 0.6], [3, 0.8], [3.25, 0.5, 48], [3.75, 0.6, 48], [4.25, 0.6], [4.75, 0.7], [5.12, 0.6, 48], [5.37, 0.7, 48], [5.62, 0.8], [5.87, 0.9]], 43, 0.26, { lado: 0.35 });
        o.golpes("cadena", [[0.5, 0.6], [2.5, 0.5, 79], [4.25, 0.6], [6.06, 0.9, 74], [6.3, 0.5, 81]], 76, 0.07, { lado: -0.5, eco: 0.7 });
        o.crece(5, 6, 0.12); o.plato(6, 0.16);
      },
      pega(o) { // cadenas, el grito y dos tajos
        o.golpes("cadena", [[0, 1], [0.15, 0.8, 81], [0.3, 1, 72], [0.55, 0.7, 79]], 76, 0.22, { lado: -0.4, eco: 0.6 });
        o.grito(0, [36, 43, 48], 0.26); o.grito(0.8, [36, 43, 48, 51], 0.30); o.bombo([[0, 1.1], [0.3, 0.8], [0.8, 1.2]], 0.42);
        o.trompas([[0.8, 1.5, 24], [0.8, 1.5, 36], [0.8, 1.5, 43, 0.7]], 0.24, { brillo: 4.6, ataque: 0.04, cuantos: 3, ancho: 0.6 });
      },
    },
    poseidon: { // mi bemol lidio: la marea. Coro de mujeres, arpas, olas y cristal
      acordes: [[39, 51, 58, 63, 67, 70], [41, 53, 57, 60, 65, 72], [36, 48, 55, 63, 67, 75], [39, 51, 58, 63, 67, 70, 79]],
      toca(o, acordes) {
        o.coro(acordes, { de: "u", a: "a", vol: 0.088, ataque: 0.34, cae: 0.6, hincha: 0.45 });
        o.cuerdas(acordes.map((a, i) => [[27], [29], [24], [27]][i].concat(a.slice(0, 4))), 0.075, { ataque: 0.3, cae: 0.6 });
        o.trompas([[0, 1.5, 70], [1.5, 0.5, 69], [2, 2, 72], [4, 1.5, 75], [5.5, 0.5, 74], [6, 3.4, 70]], 0.16, { brillo: 1.2, ataque: 0.14 });
        o.arpegio(0, [51, 53, 55, 58, 60, 63, 65, 67, 70, 72, 75, 77, 79, 82, 84, 87], 0.1, 0.24);
        o.arpegio(2, [84, 81, 77, 72, 69, 65, 60, 57, 60, 65, 69, 72, 77, 81], 0.14, 0.24);
        o.arpegio(4, [48, 55, 60, 63, 67, 72, 75, 79, 84, 79, 75, 72, 67, 63], 0.14, 0.24);
        o.arpegio(6, [51, 58, 63, 67, 70, 75, 79, 82, 87], 0.16, 0.28);
        o.arpegio(8.6, [82, 0, 79, 0, 75, 0, 0, 70, 0, 0, 63], 0.5, 0.18);
        o.golpes("cristal", [[2, 0.8, 84], [3, 0.5, 89], [4, 0.7, 87], [5, 0.5, 91], [6, 1, 87], [6.5, 0.5, 94], [8, 0.4, 91]], 87, 0.085, { lado: 0.4, eco: 0.9 });
        o.golpes("timbal", [[0, 0.8, 39], [2, 0.6, 41], [4, 0.6, 36], [6, 0.9, 39]], 39, 0.24);
        o.bombo([[0, 0.8], [6]], 0.32);
        for (const [b, dura, hacia] of [[-0.2, 2.6, 1], [1.7, 2.8, -1], [3.6, 3.4, 1], [6, 6.5, -1]]) o.soplo({ t: max(0, o.en(b)), dura: o.en(dura), vol: 0.17, q: 0.7, corre: (s) => 420 + 900 * sin(PI * min(1, s / o.en(dura))) ** 2, forma: (s) => sin(PI * min(1, s / o.en(dura))) ** 2, lado: (s) => hacia * (s / o.en(dura) * 1.4 - 0.7) });
        o.crece(4.8, 6, 0.09); o.plato(6, 0.12);
      },
      pega(o) { // la ola que rompe, arpa y cristal
        o.soplo({ t: 0, dura: 1.6, vol: 0.55, q: 0.7, corre: (s) => 380 + 1500 * exp(-s * 2.4), forma: (s) => min(1, s / 0.02) * exp(-s / 0.45), lado: (s) => 0.6 * sin(s * 3) });
        o.arpegio(0, [87, 82, 79, 75, 70, 67, 63, 58], 0.07, 0.34); o.golpes("cristal", [[0, 1], [0.8, 0.8, 94]], 87, 0.16, { lado: 0.4, eco: 0.9 });
        o.golpes("timbal", [[0, 0.8], [0.8, 1.1]], 39, 0.42); o.bombo([[0.8]], 0.4);
      },
    },
    hades: { // si menor: el descenso. Órgano, campana, susurros y un corazón
      acordes: [[35, 47, 54, 59, 62, 66], [31, 43, 55, 58, 62, 67], [36, 48, 55, 60, 64, 67], [35, 47, 54, 59, 62, 66]],
      toca(o, acordes) {
        acordes.forEach((notas, i) => notas.forEach((nota) => o.sostiene(i * 2, i === 3 ? 4 : 2, nota, TUBOS, 0.055, { cuantos: 2, ataque: 0.09, cae: 0.3, vibra: 5, desafina: 5, hincha: 0, eco: 0.7 })));
        o.coro(acordes.map((a) => a.slice(1, 5)), { de: "u", a: "o", vol: 0.125, ataque: 0.28, vibra: 14 });
        o.cuerdas([[23, 35], [19, 31], [24, 36], [23, 35]], 0.12);
        o.sostiene(1, 1, 66, ARCO, 0.085, { cuantos: 3 }); o.sostiene(2, 1.5, 67, ARCO, 0.09, { cuantos: 3 }); o.sostiene(3.5, 0.5, 70, ARCO, 0.08, { cuantos: 3 });
        o.sostiene(4, 1, 67, ARCO, 0.09, { cuantos: 3 }); o.sostiene(5, 1, 64, ARCO, 0.085, { cuantos: 3 }); o.sostiene(6, 3.5, 62, ARCO, 0.09, { cuantos: 3 });
        o.golpes("campana", [[0], [2, 0.7, 55], [4, 0.8, 60], [6, 1]], 59, 0.15, { eco: 0.9 });
        o.bombo([[0, 1], [0.4, 0.6], [2, 0.9], [2.4, 0.55], [4, 0.9], [4.4, 0.55], [6, 1.1], [6.4, 0.6], [8, 0.5], [8.4, 0.3]], 0.36, { nota: 29 });
        for (const [b, f, lado] of [[0.6, 1900, -0.8], [1.5, 2500, 0.7], [2.6, 1600, 0.8], [3.4, 2800, -0.7], [4.7, 2100, 0.5], [5.4, 1700, -0.8], [7, 2300, 0.8], [8.3, 1800, -0.6]]) o.soplo({ t: o.en(b), dura: 0.75, vol: 0.10, q: 4, corre: (s) => f * (1 + 0.25 * sin(s * 11)), forma: (s) => sin(PI * s / 0.75) ** 2 * (0.55 + 0.45 * sin(s * 47)), lado: () => lado, eco: 1 });
        o.crece(5, 6, 0.10);
      },
      pega(o) { // la campana, un corazón y los que susurran
        o.golpes("campana", [[0, 1], [0.8, 0.7, 54]], 47, 0.42, { eco: 0.9 }); o.bombo([[0, 0.7], [0.4, 0.6], [0.8, 1.1]], 0.4, { nota: 29 });
        o.soplo({ t: 0, dura: 1.3, vol: 0.22, q: 4, corre: (s) => 2100 * (1 + 0.3 * sin(s * 11)), forma: (s) => sin(PI * min(1, s / 1.3)), lado: (s) => cos(s * 4), eco: 0.9 });
        for (const nota of [35, 47, 54, 60]) o.sostiene(0, 2.4, nota, TUBOS, 0.09, { cuantos: 2, ataque: 0.05, cae: 0.4, vibra: 5, desafina: 5, hincha: 0, eco: 0.7 });
      },
    },
    atenea: { // de sol menor a sol mayor: la estrategia. La lira manda y los demás la siguen
      acordes: [[43, 55, 62, 67, 70, 74], [36, 48, 55, 64, 67, 76], [41, 53, 60, 65, 69, 77], [43, 55, 62, 67, 71, 74, 79]],
      toca(o, acordes) {
        o.coro(acordes, { de: "u", a: "a", vol: 0.066, ataque: 0.22 });
        o.cuerdas(acordes.map((a, i) => [[31], [24], [29], [31]][i].concat(a.slice(0, 5))), 0.066);
        for (const [b, nota, vol = 0.40] of [[0, 74], [1, 72, 0.3], [1.5, 74], [2, 76], [3.5, 74, 0.3], [4, 77], [5, 76, 0.24], [5.5, 74, 0.3], [6, 79], [8, 74, 0.24], [9, 71, 0.24], [10, 67, 0.24]]) { o.arpegio(b, [nota], 1, vol, { dura: 3 }); o.arpegio(b, [nota - 12], 1, vol / 2, { dura: 3 }); }
        o.arpegio(0, [0, 62, 67, 70, 0, 67, 62, 58], 0.25, 0.17); o.arpegio(2, [0, 60, 64, 67, 72, 67, 64, 60], 0.25, 0.17); o.arpegio(4, [0, 60, 65, 69, 72, 69, 65, 60], 0.25, 0.17); o.arpegio(6, [55, 62, 67, 71, 74, 79, 83], 0.2, 0.19);
        o.trompas([[4, 1, 65], [5, 0.5, 64, 0.55], [5.5, 0.5, 62, 0.65], [6, 3.4, 67], [6, 3.4, 59, 0.8], [6, 3.4, 62, 0.7]], 0.155, { brillo: 1.9 });
        o.golpes("tambor", [[0, 1], [1, 0.6], [1.5, 0.5], [1.75, 0.4], [2, 0.9], [3, 0.6], [3.5, 0.5], [3.75, 0.4], [4, 0.9], [5, 0.6], [5.25, 0.5], [5.5, 0.6], [5.75, 0.7], [6, 1]], 50, 0.20, { lado: 0.2 });
        o.golpes("timbal", [[0, 0.8], [2, 0.6, 36], [4, 0.6, 41], [6, 1]], 43, 0.24); o.bombo([[0, 0.7], [6, 0.9]], 0.32);
        o.crece(4.8, 6, 0.10); o.plato(6, 0.15);
      },
      pega(o) { // cuerdas secas y el escudo
        o.arpegio(0, [43, 55, 62, 67, 71, 74, 79], 0.035, 0.46, { dura: 2.4, blanda: 0.2 });
        o.golpes("seco", [[0, 1], [0.15, 0.7], [0.8, 1]], 60, 0.42); o.golpes("tambor", [[0, 0.8], [0.8, 1.1]], 50, 0.36); o.bombo([[0.8]], 0.36);
        o.trompas([[0.8, 1.3, 67], [0.8, 1.3, 62, 0.8], [0.8, 1.3, 55]], 0.2, { brillo: 2, ataque: 0.04 });
      },
    },
    odin: { // la, sin decir si alegre o triste: el norte. Cuerno, garganta, viento y tambor
      acordes: [[33, 45, 52, 57, 64], [41, 48, 53, 57, 60], [43, 50, 55, 59, 62], [33, 45, 52, 57, 64, 69]],
      toca(o, acordes) {
        o.coro(acordes, { de: "u", a: "o", vol: 0.115, vibra: 10 });
        o.cuerdas(acordes.map((a, i) => [[33], [29], [31], [33]][i].concat(a)), 0.07, { vibra: 6 });
        for (const [b, dura, nota, canta] of [[0, 2, 45, 1320], [2, 2, 41, 1397], [4, 2, 43, 1568], [6, 5, 45, 1320]]) grupoGarganta(o, b, dura, nota, canta);
        o.trompas([[0, 0.5, 45], [0.5, 1.4, 52], [2, 1.9, 53], [4, 1, 55], [5, 0.9, 50], [6, 3.8, 57]], 0.25, { brillo: 3.2, ataque: 0.09, cuantos: 2, arrastra: -2.2, ancho: 0.2, eco: 0.9 });
        o.bombo([[0, 1.1], [0.75, 0.7], [1.5, 0.8], [2, 1], [2.75, 0.7], [3.5, 0.8], [4, 1], [4.75, 0.7], [5.5, 0.8], [6, 1.2], [7.5, 0.45], [9, 0.35]], 0.36, { nota: 33 });
        o.golpes("seco", [[0.25, 0.4], [0.5, 0.5], [1, 0.6], [1.25, 0.4], [1.75, 0.6], [2.25, 0.4], [2.5, 0.5], [3, 0.6], [3.25, 0.4], [3.75, 0.6], [4.25, 0.4], [4.5, 0.5], [5, 0.6], [5.25, 0.5], [5.75, 0.7]], 64, 0.075, { lado: -0.4 });
        o.soplo({ t: 0, dura: 8, vol: 0.11, q: 3.2, corre: (s) => 620 + 260 * sin(s * 1.3) + 120 * sin(s * 3.1), forma: (s) => suave(s / 0.8) * suave((8 - s) / 3) * (0.7 + 0.3 * sin(s * 2.1)), lado: (s) => 0.6 * sin(s * 0.8) });
      },
      pega(o) { // el cuerno, el tambor y el viento
        o.trompas([[0, 0.7, 45], [0.8, 1.6, 52], [0.8, 1.6, 40, 0.8]], 0.4, { brillo: 3.4, ataque: 0.05, arrastra: -2.2, eco: 0.9 });
        o.bombo([[0, 0.9], [0.4, 0.6], [0.8, 1.2]], 0.4, { nota: 34 }); o.golpes("seco", [[0.2, 0.7], [0.6, 0.8]], 64, 0.18, { lado: -0.4 });
        o.soplo({ t: 0, dura: 2.4, vol: 0.22, q: 3.2, corre: (s) => 700 + 300 * sin(s * 3.1), forma: (s) => suave(s / 0.15) * suave((2.4 - s) / 1.4), lado: (s) => 0.6 * sin(s * 2) });
      },
    },
    anubis: { // mi hiyaz: la balanza. Caña, qanun, sistro y tambor de marco
      acordes: [[40, 52, 59, 64, 68, 71], [41, 53, 60, 65, 69, 72], [38, 50, 57, 62, 65, 69], [40, 52, 59, 64, 68, 71, 76]],
      toca(o, acordes) {
        o.coro(acordes, { de: "u", a: "o", vol: 0.092, ataque: 0.22, vibra: 12 });
        o.cuerdas(acordes.map((a, i) => [[28], [29], [26], [28]][i].concat(a.slice(0, 4))), 0.085);
        for (const [b, dura, nota] of [[0, 1.2, 71], [1.25, 0.25, 72], [1.5, 0.25, 71], [1.75, 0.25, 69], [2, 1.45, 72], [3.5, 0.25, 71], [3.75, 0.25, 69], [4, 0.95, 69], [5, 0.45, 68], [5.5, 0.45, 65], [6, 3.6, 64]]) {
          o.sostiene(b, dura, nota, CANA, b === 5 ? 0.08 : 0.12, { cuantos: 1, ataque: 0.045, cae: 0.12, vibra: 34, desafina: 2, hincha: 0.15, eco: 0.8, lado: -0.15 });
          o.soplo({ t: o.en(b), dura: o.en(dura) + 0.1, vol: 0.045, q: 3, corre: () => tono(nota) * 2.02, forma: (s) => suave(s / 0.04) * suave((o.en(dura) + 0.1 - s) / 0.1), lado: () => -0.15, eco: 0.8 });
        }
        o.arpegio(0, [52, 59, 64, 68, 71, 76], 0.08, 0.34, { dura: 1.6, blanda: 0.2 }); o.arpegio(2, [65, 69, 72, 77, 81, 77, 72, 69], 0.125, 0.26, { dura: 1.4, blanda: 0.2 }); o.arpegio(4, [62, 65, 69, 74, 77, 74, 69, 65], 0.125, 0.26, { dura: 1.4, blanda: 0.2 });
        o.arpegio(6, [52, 59, 64, 68, 71, 76, 80, 83, 88], 0.09, 0.34, { dura: 2, blanda: 0.2 }); o.arpegio(8.5, [76, 0, 77, 76, 0, 72, 71, 0, 0, 68, 0, 64], 0.33, 0.20, { dura: 1.6, blanda: 0.2 });
        o.golpes("tambor", [[0, 1], [2, 0.9], [4, 1], [6, 1.1], [7.5, 0.4], [8, 0.5]], 41, 0.36, { lado: 0.15 }); o.golpes("seco", [[0.5, 0.7], [1.5, 0.8], [1.75, 0.4], [2.5, 0.7], [3, 0.8], [3.5, 0.5], [4.5, 0.7], [5, 0.5], [5.5, 0.8], [5.75, 0.6]], 67, 0.14, { lado: 0.3 });
        for (let b = 0; b < 10; b += 0.5) o.soplo({ t: o.en(b), dura: 0.12, vol: 0.075 * (b % 1 ? 0.7 : 1) * (b > 6 ? 1.3 - b / 9 : 1), q: 1.6, corre: () => 7800, forma: (s) => exp(-s / 0.03) * (0.5 + 0.5 * sin(s * 260)), lado: () => 0.45, eco: 0.5 });
        o.bombo([[0, 0.9], [2, 0.5], [4, 0.6], [6, 1]], 0.34);
      },
      pega(o) { // el qanun, el sistro y el tambor de marco
        o.arpegio(0, [52, 59, 64, 65, 68, 71, 76], 0.05, 0.46, { dura: 1.6, blanda: 0.15 }); o.golpes("tambor", [[0, 1.1], [0.4, 0.6], [0.8, 1.1]], 41, 0.46, { lado: 0.15 });
        for (let b = 0; b < 1.6; b += 0.2) o.soplo({ t: o.en(b), dura: 0.12, vol: 0.22, q: 1.6, corre: () => 7800, forma: (s) => exp(-s / 0.03) * (0.5 + 0.5 * sin(s * 260)), lado: () => 0.45, eco: 0.5 });
        o.bombo([[0.8]], 0.4);
      },
    },
  };
  const grupoGarganta = (o, b, dura, nota, canta) => o.sostiene(b, dura, nota, garganta(canta * 0.72), 0.12, { cuantos: 2, ataque: 0.12, cae: 0.35, vibra: 4, desafina: 4, ancho: 0.3, hincha: 0.1, a: garganta(canta) });
  const musica = (dios, hz) => {
    const { acordes, toca } = PIEZAS[dios], m = mesa(hz, DURA, 77);
    toca(orquesta(m), acordes);
    sala(juntar(m), { dura: 3.4, apaga: 0.34, vol: 0.42 });
    for (const onda of [m.izquierda, m.derecha]) matizar(onda, hz, 1.6, 0.42);
    return acabar(m, { nivel: 0.13, baja: 3.4 });
  };
  /* El golpe de un dios: sus instrumentos en un suspiro y, con el rayo que cae detrás, un trueno. */
  const DETRAS = 0.45; // segundos, los mismos que en arte.js
  const castigo = (dios, hz) => {
    const m = mesa(hz, 3.2, 91), truena = trueno("aviso", hz), desde = round(DETRAS * hz), pista = m.pista(0.4);
    PIEZAS[dios].pega(orquesta(m));
    [truena.izquierda, truena.derecha].forEach((onda, lado) => onda.forEach((x, i) => { if (desde + i < m.n) pista[lado][desde + i] += 0.6 * x; }));
    sala(juntar(m), { dura: 2.6, apaga: 0.4, vol: 0.4 });
    for (const onda of [m.izquierda, m.derecha]) matizar(onda, hz, 1.4, 0.6);
    return acabar(m, { nivel: 0.16, baja: 1.4, mide: 1.5 });
  };
  const GOLPE = "golpe "; // y detrás, de quién
  const ACORDES = Object.fromEntries(Object.entries(PIEZAS).map(([dios, { acordes }]) => [dios, acordes.map((notas, i) => [i * 2 * PULSO, notas])]));
  const TOPE = 0.72; // el volumen, cuando está al máximo: así caben a la vez el trueno y la música

  /* ---- El altavoz ---- */

  const PASOS = { nubes: "lejos", rayo: "cerca", corona: "encima" }; // el trueno de cada paso de la entrada
  const PACIENCIA = 1700; // ms que la entrada espera, como mucho, a que esté todo calculado
  const ATASCO = 3000; // ms: un altavoz que tarda esto en encenderse tiene parada la ventana
  const TARDE = { trueno: 0.6, musica: 1.5 }; // segundos: lo que llega más tarde ya no pega con lo que se ve, y se calla

  /* Lo que suena en la ventana, con los `gustos` de quien la usa: volumen (de 0 a 100), musica, truenos y silencio. Las ondas las
     calculan unos obreros aparte, para que el dibujo no se pare. Si no hay altavoz, o no dejan usarlo, todo sigue igual pero callado; y si
     se atasca, se calla y llama a `alAtascarse`. */
  const abrir = (gustos, alAtascarse = () => {}) => {
    gustos = { ...gustos };
    const ondas = new Map(), faltan = new Set(), esperan = new Map(), suenan = new Set(); // hechas, encargadas, las que ya deberían sonar y las que suenan
    let contexto = null, salida = null, toca = null, limite = 0; // `toca`: lo que suena en la entrada de ahora
    const fuerza = () => (gustos.silencio ? 0 : TOPE * (gustos.volumen / 100) ** 1.5);

    const encender = () => {
      if (contexto) {
        if (contexto.state !== "running") contexto.resume().catch(() => {});
        return true;
      }
      const antes = performance.now();
      try {
        contexto = new AudioContext();
        salida = contexto.createGain();
        salida.gain.value = fuerza();
        salida.connect(contexto.destination);
        const nada = contexto.createBufferSource(); // al primer sonido le cuesta arrancar: que sea uno que no se oye
        nada.buffer = contexto.createBuffer(1, 128, contexto.sampleRate);
        nada.connect(salida);
        nada.start();
        contexto.onstatechange = ponerseAlDia;
      } catch {
        contexto = null;
      }
      if (contexto && performance.now() - antes > ATASCO) {
        contexto.close().catch(() => {});
        contexto = null;
        gustos.silencio = true;
        alAtascarse();
      }
      return Boolean(contexto);
    };
    const descansar = () => { // encendido gasta, aunque no suene nada
      if (!suenan.size && !toca && !esperan.size) contexto.suspend().catch(() => {});
    };
    const sonar = (cual, desde) => {
      const fuente = contexto.createBufferSource(), mando = contexto.createGain(), voz = { cual, fuente, mando }, ya = contexto.currentTime;
      fuente.buffer = ondas.get(cual);
      fuente.connect(mando);
      mando.connect(salida);
      if (desde) {
        mando.gain.setValueAtTime(0, ya);
        mando.gain.linearRampToValueAtTime(1, ya + 0.12);
      }
      fuente.onended = () => {
        suenan.delete(voz);
        descansar();
      };
      suenan.add(voz);
      fuente.start(0, desde);
    };
    const apagar = ({ fuente, mando }, segundos) => {
      const ya = contexto.currentTime;
      mando.gain.setTargetAtTime(0, ya, segundos / 5);
      fuente.stop(ya + segundos);
    };
    const cortar = () => {
      toca = null;
      esperan.clear();
      for (const voz of suenan) apagar(voz, 0.5);
    };
    /* Suena lo que ya debería sonar, si está calculado y el altavoz despierto. */
    const ponerseAlDia = () => {
      if (contexto.state !== "running") return;
      for (const [cual, cuando] of esperan) {
        if (!ondas.has(cual)) continue;
        const tarde = (performance.now() - cuando) / 1000, esMusica = cual in PIEZAS;
        esperan.delete(cual);
        if (tarde <= TARDE[esMusica ? "musica" : "trueno"]) sonar(cual, esMusica && tarde > 0.03 ? tarde : 0); // la música entra por donde iría ya
      }
    };
    const lanzar = (cual) => {
      esperan.set(cual, performance.now());
      ponerseAlDia();
    };
    /* Un obrero por encargo. Cuando acaba, se va. */
    const encargar = (cuales) => {
      const nuevas = cuales.filter((cual) => !ondas.has(cual) && !faltan.has(cual));
      if (!nuevas.length) return;
      const obrero = new Worker("/sonido.js"), hz = contexto.sampleRate;
      const menos = (cual) => {
        faltan.delete(cual);
        if (!nuevas.some((otra) => faltan.has(otra))) obrero.terminate();
      };
      obrero.onmessage = ({ data: { cual, izquierda, derecha } }) => {
        const onda = contexto.createBuffer(2, izquierda.length, hz);
        [izquierda, derecha].forEach((lado, i) => onda.copyToChannel(lado, i));
        ondas.set(cual, onda);
        menos(cual);
        ponerseAlDia();
      };
      obrero.onerror = () => nuevas.forEach(menos);
      for (const cual of nuevas) {
        faltan.add(cual);
        obrero.postMessage({ cual, hz });
      }
    };

    /* Algo corto, fuera de la entrada. De uno en uno: el nuevo apaga al anterior. */
    const solo = (cual) => {
      if (!fuerza() || !encender()) return;
      for (const voz of suenan) if (voz.cual === "aviso" || voz.cual.startsWith(GOLPE)) apagar(voz, 0.15);
      encargar([cual]);
      lanzar(cual);
    };

    return {
      poner(cambios) {
        Object.assign(gustos, cambios);
        if (contexto) salida.gain.setTargetAtTime(fuerza(), contexto.currentTime, 0.03);
      },
      /* Va a salir la entrada de un dios. Cuanto antes se diga, mejor: calcularlo todo lleva cerca de un segundo. */
      presentar(dios) {
        cortar();
        if (!fuerza() || !(gustos.musica || gustos.truenos) || !encender()) return;
        toca = { musica: gustos.musica && dios, truenos: gustos.truenos };
        limite = performance.now() + PACIENCIA;
        for (const cual of [...ondas.keys()]) if (cual in PIEZAS && cual !== dios) ondas.delete(cual); // cada una ocupa lo suyo: solo se guarda la última
        if (toca.musica) encargar([dios]);
        if (toca.truenos) encargar(Object.values(PASOS));
      },
      /* Si aún falta algo de lo que tiene que sonar al coronarlo. */
      espera: () => Boolean(toca) && [toca.musica, toca.truenos && PASOS.corona].some((cual) => faltan.has(cual)) && performance.now() < limite,
      paso(cual) {
        if (!toca) return;
        if (toca.truenos && cual in PASOS) lanzar(PASOS[cual]);
        if (toca.musica && cual === "corona") lanzar(toca.musica);
        if (cual !== "fin") return;
        toca = null; // el último acorde se apaga solo
        descansar();
      },
      callar() {
        cortar();
        if (contexto) descansar();
      },
      tronar() { solo("aviso"); },
      castigar(dios) { solo(GOLPE + dios); },
      /* Calcula el golpe de un dios antes de que haga falta: así cae con lo que se ve. */
      preparar(dios) {
        if (!fuerza() || !encender()) return;
        encargar([GOLPE + dios]);
        descansar();
      },
    };
  };
  /* Y esto es el obrero: el mismo fichero, abierto aparte. */
  if (typeof WorkerGlobalScope !== "undefined") {
    addEventListener("message", ({ data: { cual, hz } }) => {
      const { izquierda, derecha } = cual in TRUENOS ? trueno(cual, hz) : cual.startsWith(GOLPE) ? castigo(cual.slice(GOLPE.length), hz) : musica(cual, hz);
      postMessage({ cual, izquierda, derecha }, [izquierda.buffer, derecha.buffer]);
    });
  }

  return { ACORDES, TOPE, trueno, musica, castigo, abrir };
})();
