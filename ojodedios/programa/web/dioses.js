"use strict";
/* El panteón: cada dios, esculpido con distancias a formas simples. Miran hacia +z, con la y hacia arriba y los ojos cerca del cero.
   De la escultura a las letras va arte.js; aquí solo está la piedra. */
const Dioses = (() => {
  const { sqrt, abs, min, max, floor, sin, cos, atan2, exp } = Math;
  const entre = (x, a, b) => min(b, max(a, x));
  const resto = (x) => x - floor(x); // de 0 a 1

  // ---- el cincel ----

  const elipsoide = (x, y, z, rx, ry, rz) => {
    const a = x / rx, b = y / ry, c = z / rz, d = a / rx, e = b / ry, f = c / rz;
    const lejos = sqrt(a * a + b * b + c * c);
    return lejos * (lejos - 1) / (sqrt(d * d + e * e + f * f) || 1e-6);
  };
  const cono = (x, y, z, ax, ay, az, bx, by, bz, ra, rb) => { // de un punto a otro, cada vez más fino
    const px = x - ax, py = y - ay, pz = z - az, qx = bx - ax, qy = by - ay, qz = bz - az;
    const t = entre((px * qx + py * qy + pz * qz) / (qx * qx + qy * qy + qz * qz), 0, 1);
    const dx = px - qx * t, dy = py - qy * t, dz = pz - qz * t;
    return sqrt(dx * dx + dy * dy + dz * dz) - ra - (rb - ra) * t;
  };
  const aro = (x, y, z, rx, rz, alto, grueso) => { // una cinta ovalada, tumbada
    const lejos = sqrt(x * x / (rx * rx) + z * z / (rz * rz)), d = abs(lejos - 1) * min(rx, rz), h = max(0, abs(y) - alto);
    return sqrt(d * d + h * h) - grueso;
  };
  const juntar = (a, b, k) => {
    const h = max(k - abs(a - b), 0) / k;
    return min(a, b) - h * h * k * 0.25;
  };
  const quitar = (a, b, k) => -juntar(-a, b, k);

  /* Pelo, barba y bigote son un bulto liso con surcos. La fase dice en qué punto del mechón se está: en cada vuelta de pi, un surco.
     De lejos los surcos no cuentan: basta con su altura media. */
  const LEJOS = 0.15;
  let finura = 1; // en una figura pequeña, menos mechones y más gordos: si no, no se distinguen
  const conSurcos = (d, hondo, fase, x, y) => (d > LEJOS ? d - hondo * 0.64 : d - hondo * abs(sin(fase(x, y))));
  const radial = (x, y) => sqrt(x * x + y * y);

  /* De qué está hecho cada punto. arte.js sabe qué color y qué trazo le toca a cada materia. */
  const MATERIA = { piedra: 0, pelo: 1, oro: 2, pintura: 3, metal: 4, crin: 5, marca: 6, noche: 7 };
  /* Una pieza: su distancia, una esfera que la contiene, cuánta luz devuelve y, si tiene mechones, su fase. */
  const pieza = (mide, esfera, tono = 1, materia = MATERIA.piedra, fase = null) => ({ mide, esfera, tono, materia, fase });
  /* Si la esfera ya queda más lejos que lo más cercano, la pieza no se mide. */
  const reunir = (piezas) => (x, y, z) => {
    let d = 9;
    for (let i = 0; i < piezas.length; i++) {
      const [ex, ey, ez, er] = piezas[i].esfera, dx = x - ex, dy = y - ey, dz = z - ez;
      if (sqrt(dx * dx + dy * dy + dz * dz) - er < d) d = min(d, piezas[i].mide(x, y, z));
    }
    return d;
  };

  // ---- lo que comparten ----

  const rostro = (x, y, z) => {
    x = abs(x);
    let d = elipsoide(x, y - 0.32, z - 0.02, 0.50, 0.60, 0.56);
    d = juntar(d, elipsoide(x, y + 0.02, z - 0.10, 0.43, 0.48, 0.45), 0.16);
    d = juntar(d, elipsoide(x - 0.31, y - 0.02, z - 0.36, 0.14, 0.09, 0.13), 0.12);         // pómulos
    d = juntar(d, cono(x, y, z, 0.06, 0.300, 0.605, 0.43, 0.425, 0.36, 0.074, 0.045), 0.06); // cejas
    d = quitar(d, elipsoide(x - 0.228, y - 0.175, z - 0.62, 0.178, 0.112, 0.20), 0.05);      // cuencas
    d = min(d, elipsoide(x - 0.225, y - 0.172, z - 0.41, 0.132, 0.078, 0.095));             // ojos de piedra
    d = juntar(d, cono(x, y, z, 0, 0.31, 0.585, 0, -0.05, 0.735, 0.056, 0.080), 0.07);       // nariz
    d = juntar(d, elipsoide(x - 0.085, y + 0.075, z - 0.645, 0.058, 0.046, 0.070), 0.04);
    return min(d, elipsoide(x, y + 0.325, z - 0.560, 0.095, 0.036, 0.05));                  // labio
  };
  const ESFERA_ROSTRO = [0, 0.18, 0.12, 0.80];
  const hueco = (x, y, z) => -elipsoide(x, y - 0.12, z - 0.62, 0.47, 0.54, 0.50); // por donde asoma la cara
  const faseBarba = (x, y) => {
    const giro = atan2(x, 0.35 - y);
    return giro * 13 * finura + 0.9 * sin(radial(x, y - 0.35) * 9 + 1.2 * giro) + 0.6;
  };
  const faseBigote = (x, y) => (y + 0.55 * abs(x)) * 30;
  const bigote = (x, y, z) => {
    x = abs(x);
    let d = cono(x, y, z, 0.040, -0.165, 0.655, 0.23, -0.235, 0.60, 0.070, 0.082);
    d = juntar(d, cono(x, y, z, 0.23, -0.235, 0.60, 0.42, -0.43, 0.46, 0.080, 0.035), 0.05);
    return conSurcos(d, 0.012, faseBigote, x, y);
  };
  const BIGOTE = pieza(bigote, [0, -0.28, 0.52, 0.55], 1.6, MATERIA.pelo, faseBigote);
  const cuello = (ancho) => (x, y, z) => juntar(cono(x, y, z, 0, -0.45, -0.08, 0, -1.15, -0.10, ancho, ancho * 1.12), cono(abs(x), y, z, 0.20, -0.94, -0.10, 0.95, -1.22, -0.14, ancho * 0.6, ancho * 0.75), 0.18);

  // ---- Zeus: melena, barba en llamas y laurel ----

  const faseMelena = (x, y) => radial(x / 0.62, (y - 0.10) / 0.80) * 15 * finura + 0.8 * sin(atan2(x, y - 0.10) * 5.5 + 0.5);
  const melena = (x, y, z) => {
    const ax = abs(x);
    let d = elipsoide(x, y - 0.42, z + 0.08, 0.67, 0.58, 0.62);
    d = juntar(d, cono(ax, y, z, 0.57, 0.40, 0.02, 0.49, -0.42, 0.00, 0.15, 0.08), 0.20);
    d = juntar(d, cono(ax, y, z, 0.12, 0.76, 0.32, 0.46, 0.58, 0.32, 0.16, 0.14), 0.14);
    return max(conSurcos(d, 0.055, faseMelena, x, y), hueco(x, y, z));
  };
  const barba = (x, y, z) => {
    let d = elipsoide(x, y + 0.46, z - 0.14, 0.52, 0.48, 0.42);
    d = juntar(d, elipsoide(x, y + 0.72, z - 0.20, 0.30, 0.27, 0.30), 0.14);
    d = juntar(d, elipsoide(abs(x) - 0.47, y + 0.20, z - 0.14, 0.13, 0.30, 0.24), 0.12);    // patillas
    return conSurcos(d, 0.055, faseBarba, x, y);
  };
  /* La corona: dos ramas de laurel, de las sienes a la frente, con una fila de hojas hacia arriba y otra hacia abajo. */
  const RAMA = 5, ENTRE = 0.290, ARO = [0.735, 0.38, 0.56];
  const unitario = (v) => { const largo = Math.hypot(...v) || 1; return v.map((c) => c / largo); };
  const cruz = (a, b) => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];
  const HOJAS = [0.80, -0.50].map((alza, fila) => Array.from({ length: RAMA }, (_, i) => {
    const t = 0.20 + (i + fila / 2) * ENTRE, seno = sin(t), coseno = cos(t);
    const centro = [ARO[0] * seno, 0.40 + ARO[1] * coseno + (fila ? -0.03 : 0.08), ARO[2] * coseno];
    const rama = unitario([-ARO[0] * coseno, ARO[1] * seno, ARO[2] * seno]);
    const fuera = unitario([centro[0] / 0.45, (centro[1] - 0.42) / 0.34, (centro[2] + 0.08) / 0.38]);
    const largo = unitario(rama.map((c, k) => c * cos(alza) + cruz(rama, fuera)[k] * sin(alza)));
    return { centro, largo, ancho: cruz(fuera, largo), fuera };
  }));
  const laurel = (x, y, z) => {
    x = abs(x);
    const t = (atan2(x / ARO[0], z / ARO[2]) - 0.20) / ENTRE;
    let d = 9;
    for (let fila = 0; fila < 2; fila++) {
      const cerca = floor(t - fila / 2);
      for (let i = max(0, min(cerca, RAMA - 2)), n = i + 1; i <= n; i++) {
        const { centro: o, largo: l, ancho: a, fuera: n2 } = HOJAS[fila][i], px = x - o[0], py = y - o[1], pz = z - o[2];
        const u = px * l[0] + py * l[1] + pz * l[2] - 0.07, v = px * a[0] + py * a[1] + pz * a[2], w = px * n2[0] + py * n2[1] + pz * n2[2] - 0.02;
        d = min(d, elipsoide(u, v, w, 0.165, 0.052 - 0.022 * entre(u / 0.165, -1, 1), 0.040) * 0.8);
      }
    }
    return d;
  };

  // ---- Kratos: rapado, ceniza en la piel, la pintura roja sobre un ojo y la cicatriz sobre el otro ----

  const cicatriz = (x, y) => abs(x + 0.232 - 0.05 * (y - 0.16)); // lo lejos que se está de ella
  const cabezaKratos = (sx, y, z) => {
    const x = abs(sx);
    let d = elipsoide(x, y - 0.31, z + 0.01, 0.49, 0.58, 0.57);
    d = juntar(d, elipsoide(x, y + 0.10, z - 0.10, 0.43, 0.46, 0.44), 0.14);
    d = juntar(d, elipsoide(x - 0.33, y + 0.22, z - 0.12, 0.13, 0.15, 0.20), 0.12);          // quijada
    d = juntar(d, elipsoide(x - 0.31, y - 0.02, z - 0.38, 0.13, 0.075, 0.12), 0.09);
    d = juntar(d, cono(x, y, z, 0.050, 0.262, 0.640, 0.43, 0.415, 0.385, 0.090, 0.055), 0.05); // ceño
    d = quitar(d, elipsoide(x - 0.225, y - 0.158, z - 0.64, 0.172, 0.092, 0.21), 0.04);
    d = min(d, elipsoide(x - 0.222, y - 0.158, z - 0.41, 0.130, 0.068, 0.095));
    d = juntar(d, cono(x, y, z, 0, 0.30, 0.59, 0, -0.045, 0.735, 0.062, 0.090), 0.06);
    d = juntar(d, elipsoide(x - 0.095, y + 0.070, z - 0.645, 0.062, 0.048, 0.070), 0.04);
    let oreja = elipsoide(x - 0.515, y - 0.12, z + 0.03, 0.055, 0.155, 0.105);
    oreja = quitar(oreja, elipsoide(x - 0.575, y - 0.13, z + 0.00, 0.045, 0.100, 0.060), 0.02);
    d = min(juntar(d, oreja, 0.03), elipsoide(x, y + 0.318, z - 0.560, 0.110, 0.034, 0.05));
    if (z > 0.2) {
      if (y > -0.12 && y < 0.52) d += 0.030 * exp(-((cicatriz(sx, y) / 0.018) ** 2));
      if (y > 0.36) d += 0.014 * exp(-(((x - 0.045) / 0.014) ** 2)) * entre((0.52 - y) * 9, 0, 1); // el entrecejo
    }
    return d;
  };
  const faseKratos = (x, y) => atan2(x, 0.50 - y) * 21 * finura + 0.6 * sin(radial(x, y - 0.5) * 14);
  const barbaKratos = (x, y, z) => {
    const ax = abs(x);
    let d = elipsoide(x, y + 0.45, z - 0.20, 0.40, 0.30, 0.36);
    d = juntar(d, elipsoide(x, y + 0.67, z - 0.31, 0.23, 0.22, 0.21), 0.14);
    d = juntar(d, elipsoide(ax - 0.415, y + 0.13, z - 0.14, 0.085, 0.26, 0.17), 0.08);
    d = quitar(d, elipsoide(x, y + 0.315, z - 0.66, 0.125, 0.050, 0.16), 0.03);              // la boca
    return conSurcos(d, 0.034, faseKratos, x, y);
  };
  const bigoteKratos = (x, y, z) => {
    x = abs(x);
    const d = juntar(cono(x, y, z, 0.03, -0.185, 0.665, 0.19, -0.245, 0.605, 0.050, 0.055), cono(x, y, z, 0.19, -0.245, 0.605, 0.27, -0.44, 0.50, 0.055, 0.055), 0.04);
    return conSurcos(d, 0.010, faseBigote, x, y);
  };
  /* La pintura: una franja de la coronilla a la mejilla, por encima del ojo de piedra. */
  const pintado = (x, y, z) => {
    if (z < -0.30 && y < 0.6) return false;
    const centro = 0.225 - 0.10 * max(0, y - 0.42), ancho = y > 0.10 ? 0.090 + 0.05 * entre((y - 0.30) / 0.5, 0, 1) : 0.090 + 0.26 * (y - 0.10);
    return y > -0.24 && abs(x - centro) < ancho;
  };

  // ---- Kratos joven (era griega): afeitado, mandíbula afilada, cicatriz profunda y tatuaje carmesí ----

  const cabezaKratosJoven = (sx, y, z) => {
    const x = abs(sx);
    // Cráneo algo más esbelto y anguloso que en su etapa nórdica.
    let d = elipsoide(x, y - 0.30, z + 0.01, 0.47, 0.57, 0.55);
    d = juntar(d, elipsoide(x, y + 0.08, z - 0.12, 0.39, 0.45, 0.42), 0.13);
    d = juntar(d, elipsoide(x - 0.30, y + 0.26, z - 0.14, 0.115, 0.145, 0.185), 0.10);        // mandíbula marcada
    d = juntar(d, elipsoide(x, y + 0.45, z - 0.40, 0.175, 0.145, 0.170), 0.11);               // barbilla cuadrada y limpia
    d = juntar(d, elipsoide(x - 0.315, y - 0.01, z - 0.39, 0.135, 0.068, 0.12), 0.08);        // pómulos afilados
    d = juntar(d, cono(x, y, z, 0.042, 0.258, 0.648, 0.43, 0.425, 0.375, 0.088, 0.052), 0.045); // ceño feroz en V
    d = quitar(d, elipsoide(x - 0.224, y - 0.158, z - 0.64, 0.172, 0.090, 0.215), 0.038);     // cuencas más hondas
    d = min(d, elipsoide(x - 0.222, y - 0.158, z - 0.41, 0.130, 0.068, 0.095));               // ojos
    d = juntar(d, cono(x, y, z, 0, 0.305, 0.595, 0, -0.042, 0.742, 0.055, 0.084), 0.055);     // nariz recta griega
    d = juntar(d, elipsoide(x - 0.088, y + 0.068, z - 0.650, 0.058, 0.045, 0.068), 0.038);
    // Labio tenso y serio, bien definido al no llevar barba.
    d = quitar(d, elipsoide(x, y + 0.312, z - 0.625, 0.145, 0.024, 0.095), 0.022);
    d = juntar(d, elipsoide(x, y + 0.278, z - 0.578, 0.122, 0.030, 0.052), 0.026);
    d = juntar(d, elipsoide(x, y + 0.352, z - 0.562, 0.105, 0.030, 0.048), 0.026);
    d = juntar(d, elipsoide(x, y + 0.432, z - 0.525, 0.120, 0.058, 0.082), 0.050);            // mentón firme
    let oreja = elipsoide(x - 0.495, y - 0.11, z + 0.03, 0.052, 0.152, 0.100);
    oreja = quitar(oreja, elipsoide(x - 0.552, y - 0.12, z + 0.00, 0.042, 0.096, 0.058), 0.02);
    d = juntar(d, oreja, 0.028);
    if (z > 0.18) {
      if (y > -0.14 && y < 0.52) d += 0.034 * exp(-((cicatriz(sx, y) / 0.015) ** 2));        // cicatriz más nítida
      if (y > 0.30 && y < 0.56) d += 0.018 * exp(-(((x - 0.042) / 0.013) ** 2)) * entre((0.56 - y) * 8, 0, 1); // entrecejo tenso
    }
    return d;
  };
  // Arnés cruzado de cuero/bronce espartano sobre el pecho/trapecio.
  const arnesKratos = (x, y, z) => {
    const bandolera = cono(x, y, z, 0.44, -0.66, 0.02, -0.34, -1.22, 0.42, 0.072, 0.090);
    const hombrera = elipsoide(x - 0.46, y + 0.90, z - 0.02, 0.19, 0.095, 0.21);
    return min(bandolera, hombrera);
  };
  const pintadoJoven = (x, y, z) => {
    if (z < -0.28 && y < 0.55) return false;
    // Franja espartana afilada desde la coronilla, cruzando el ojo derecho hasta la mejilla y bajando al cuello.
    const curva = y > 0.20 ? 0.228 - 0.12 * max(0, y - 0.40) : 0.228 + 0.09 * max(0, 0.20 - y);
    const ancho = y > 0.14 ? 0.088 + 0.055 * entre((y - 0.30) / 0.50, 0, 1) : 0.082 - 0.09 * entre((0.14 - y) / 0.50, 0, 1);
    if (y > -0.34 && abs(x - curva) < max(0.036, ancho)) return true;
    // Prolongación diagonal del tatuaje sobre el cuello hacia el pecho.
    const cuelloX = 0.22 + (0.05 - y) * 0.22;
    return y <= -0.30 && y > -1.15 && z > -0.05 && abs(x - cuelloX) < 0.085;
  };

  // ---- Poseidón: pelo y barba que ondean como bajo el agua, corona de puntas y el tridente al lado ----

  const faseMar = (x, y) => radial(x / 0.62, (y - 0.10) / 0.95) * 12 * finura + 2.1 * sin(y * 8 + abs(x) * 3) + 0.4;
  const melenaMar = (x, y, z) => {
    const ax = abs(x);
    let d = elipsoide(x, y - 0.40, z + 0.08, 0.57, 0.50, 0.60);
    d = juntar(d, cono(ax, y, z, 0.47, 0.34, 0.02, 0.50, -0.30, 0.02, 0.13, 0.13), 0.18);
    d = juntar(d, cono(ax, y, z, 0.50, -0.30, 0.02, 0.66, -0.78, 0.04, 0.13, 0.04), 0.10);
    d = juntar(d, cono(ax, y, z, 0.50, -0.20, -0.05, 0.50, -0.86, 0.00, 0.12, 0.04), 0.10);
    return max(conSurcos(d, 0.060, faseMar, x, y), hueco(x, y, z));
  };
  const faseBarbaMar = (x, y) => atan2(x, 0.55 - y) * 15 * finura + 1.7 * sin(y * 11 + 0.8);
  const barbaMar = (x, y, z) => {
    const ax = abs(x);
    let d = elipsoide(x, y + 0.42, z - 0.16, 0.47, 0.40, 0.40);
    d = juntar(d, cono(x, y, z, 0, -0.62, 0.24, 0, -1.02, 0.26, 0.24, 0.05), 0.14);
    d = juntar(d, cono(ax, y, z, 0.24, -0.62, 0.20, 0.33, -0.95, 0.22, 0.14, 0.03), 0.08);
    d = juntar(d, elipsoide(ax - 0.45, y + 0.16, z - 0.14, 0.12, 0.28, 0.22), 0.12);
    return conSurcos(d, 0.055, faseBarbaMar, x, y);
  };
  const PUNTAS = [[0, 0.42], [0.42, 0.31], [0.82, 0.22]].map(([t, alto]) => [0.55 * sin(t), 0.60 + 0.03 * cos(t), 0.565 * cos(t) - 0.02, alto]);
  const coronaMar = (x, y, z) => {
    const ax = abs(x);
    let d = aro(x, y - 0.58 - 0.05 * z, z + 0.02, 0.560, 0.575, 0.045, 0.026);
    for (const [px, py, pz, alto] of PUNTAS) {
      d = min(d, cono(ax, y, z, px, py, pz, px * 1.12, py + alto, pz * 1.02, 0.052, 0.016), elipsoide(ax - px * 1.12, y - py - alto, z - pz * 1.02, 0.034, 0.034, 0.034));
    }
    return d;
  };
  const tridente = (x, y, z) => {
    x -= 0.770;
    z -= 0.26;
    const ax = abs(x);
    let d = cono(x, y, z, 0, -1.0, 0, 0, 0.60, 0, 0.028, 0.026);
    d = min(d, cono(ax, y, z, 0, 0.13, 0, 0.130, 0.20, 0, 0.028, 0.028), cono(ax, y, z, 0.130, 0.20, 0, 0.130, 0.48, 0, 0.028, 0.022));
    return min(d, cono(ax, y, z, 0, 0.74, 0, 0.060, 0.56, 0, 0.012, 0.018), cono(ax - 0.130, y, z, 0, 0.60, 0, 0.040, 0.45, 0, 0.010, 0.016), cono(ax - 0.130, y, z, 0, 0.60, 0, -0.045, 0.45, 0, 0.010, 0.016));
  };

  // ---- Hades: el yelmo de la oscuridad. Dentro no se ve más que el ojo ----

  const cascara = (x, y, z, crece) => {
    let d = elipsoide(x, y - 0.32, z - 0.01, 0.55 + crece, 0.62 + crece, 0.61 + crece);
    d = juntar(d, elipsoide(x, y + 0.10, z - 0.10, 0.47 + crece, 0.50 + crece, 0.50 + crece), 0.12);
    return juntar(d, cono(abs(x), y, z, 0.27, -0.25, 0.36, 0.17, -0.70, 0.46, 0.16 + crece, 0.05 + crece), 0.10); // las carrilleras acaban en punta
  };
  const abertura = (x, y, z) => min(elipsoide(x - 0.245, y - 0.165 - 0.16 * (x - 0.245), z - 0.66, 0.190, 0.100, 0.34), elipsoide(x, y + 0.46, z - 0.70, 0.105, 0.47, 0.40)); // los ojos, rasgados, y la boca
  const yelmoHades = (x, y, z) => {
    x = abs(x);
    let d = max(cascara(x, y, z, 0.05), -cascara(x, y, z, -0.01));
    if (d < 0.1) d += 0.020 * exp(-(((abs(radial(x - 0.10, y - 0.62) - 0.30) - 0.035) / 0.016) ** 2)) * entre((y - 0.36) * 12, 0, 1); // dos volutas grabadas en la frente
    d = max(d, -y - 0.34 - 1.35 * max(0, z - 0.12));                                          // por detrás es más corto
    d = quitar(d, abertura(x, y, z), 0.02);
    d = min(d, cono(x, y, z, 0, 0.62, 0.635, 0, -0.02, 0.735, 0.050, 0.030));                 // el nasal
    return min(d, cono(x, y, z, 0.03, 0.300, 0.71, 0.47, 0.420, 0.45, 0.040, 0.030));         // el borde de las cejas
  };
  const LLAMAS = [[0, 0.42, 0.00], [0.46, 0.40, 0.08], [0.92, 0.36, 0.15], [1.42, 0.30, 0.20]].map(([t, alto, abre]) => [0.50 * sin(t), 0.70 - 0.04 * t, 0.50 * cos(t) - 0.02, alto, abre]);
  const coronaHades = (x, y, z) => {
    x = abs(x);
    let d = 9;
    for (const [px, py, pz, alto, abre] of LLAMAS) {
      const mx = px + abre * 0.75, my = py + alto * 0.52;
      d = min(d, cono(x, y, z, px, py - 0.06, pz, mx, my, pz * 0.96, 0.070, 0.044), cono(x, y, z, mx, my, pz * 0.96, px + abre * 0.45, py + alto, pz * 0.90, 0.044, 0.008));
    }
    return d;
  };
  const faseHades = (x, y) => (x * 1.25 + 0.05 * sin(y * 9)) * 22 * finura + 0.4;
  const barbaHades = (x, y, z) => conSurcos(juntar(elipsoide(x, y + 0.52, z - 0.18, 0.33, 0.26, 0.32), cono(x, y, z, 0, -0.60, 0.28, 0, -1.02, 0.30, 0.25, 0.07), 0.14), 0.050, faseHades, x, y);

  // ---- Atenea: el casco subido, con su cimera, y la melena suelta ----

  const caraAtenea = (x, y, z) => {
    x = abs(x);
    let d = elipsoide(x, y - 0.30, z - 0.02, 0.46, 0.58, 0.54);
    d = juntar(d, elipsoide(x, y + 0.05, z - 0.13, 0.355, 0.44, 0.42), 0.18);
    d = juntar(d, elipsoide(x, y + 0.42, z - 0.40, 0.12, 0.09, 0.11), 0.12);                  // barbilla
    d = juntar(d, elipsoide(x - 0.25, y - 0.00, z - 0.39, 0.12, 0.09, 0.11), 0.12);
    d = juntar(d, cono(x, y, z, 0.07, 0.330, 0.575, 0.39, 0.395, 0.385, 0.045, 0.024), 0.06);
    d = quitar(d, elipsoide(x - 0.212, y - 0.180, z - 0.61, 0.168, 0.108, 0.19), 0.05);
    d = min(d, elipsoide(x - 0.210, y - 0.176, z - 0.40, 0.132, 0.084, 0.095));
    d = juntar(d, cono(x, y, z, 0, 0.32, 0.560, 0, -0.03, 0.680, 0.040, 0.054), 0.07);
    d = juntar(d, elipsoide(x - 0.052, y + 0.050, z - 0.620, 0.038, 0.034, 0.050), 0.03);
    d = min(d, elipsoide(x - 0.035, y + 0.205, z - 0.535, 0.068, 0.026, 0.05), elipsoide(x, y + 0.258, z - 0.525, 0.078, 0.034, 0.05)); // los labios
    return d;
  };
  const cascoAtenea = (x, y, z) => {
    x = abs(x);
    let d = max(elipsoide(x, y - 0.44, z + 0.04, 0.565, 0.56, 0.62), 0.50 - y - 0.24 * entre(z, -1, 0.6) + 0.20 * x);
    d = min(d, cono(x, y, z, 0, 0.60, 0.605, 0.50, 0.47, 0.20, 0.040, 0.034));                // la visera, en pico
    d = min(d, cono(x, y, z, 0.50, 0.47, 0.20, 0.56, 0.24, -0.16, 0.034, 0.030));
    return quitar(d, elipsoide(x - 0.20, y - 0.80, z - 0.44, 0.125, 0.050, 0.16), 0.02);      // los ojos del casco, vacíos
  };
  const faseCrin = (x, y) => y * 34 * finura + abs(x) * 6;
  const cimera = (x, y, z) => {
    const r = sqrt((y - 0.46) ** 2 + (z + 0.06) ** 2), arco = max(abs(r - 0.70) - 0.125, 0.52 - y - 0.5 * max(0, -z));
    return max(arco, abs(x) - 0.075 - 0.03 * sin(z * 5)) * 0.85 - 0.012;
  };
  const faseRizos = (x, y) => abs(x) * 19 * finura + 1.9 * sin(y * 12 + abs(x) * 4);
  const rizos = (x, y, z) => {
    const ax = abs(x);
    let d = cono(ax, y, z, 0.47, 0.34, 0.06, 0.45, -0.32, 0.06, 0.105, 0.120);
    d = juntar(d, cono(ax, y, z, 0.45, -0.32, 0.06, 0.40, -0.92, 0.18, 0.120, 0.060), 0.08);
    d = juntar(d, cono(ax, y, z, 0.36, -0.20, -0.16, 0.62, -0.82, -0.10, 0.160, 0.070), 0.10);
    return conSurcos(d, 0.050, faseRizos, x, y);
  };
  const egida = (x, y, z) => { // el pectoral, con sus escamas
    const d = elipsoide(x, y + 1.18, z - 0.02, 0.86, 0.36, 0.42), f = floor((y + 2) / 0.075);
    return d - 0.018 * abs(sin((x + (f % 2) * 0.05) * 31)) * abs(sin((y + 2) / 0.075 * 3.1416));
  };

  // ---- Odín: el sombrero del caminante. Dio un ojo por saberlo todo ----

  const rostroOdin = (sx, y, z) => {
    let d = rostro(sx, y, z);
    if (sx > 0) { // el ojo que falta: el párpado cerrado y el tajo
      d = juntar(d, elipsoide(sx - 0.225, y - 0.165, z - 0.44, 0.150, 0.085, 0.090), 0.05);
      if (z > 0.2 && y > -0.10 && y < 0.44) d += 0.030 * exp(-(((sx - 0.235 + 0.12 * (y - 0.16)) / 0.018) ** 2)) + 0.016 * exp(-(((y - 0.135) / 0.014) ** 2)) * entre((0.14 - abs(sx - 0.225)) * 20, 0, 1);
    }
    return d;
  };
  const sombrero = (x, y, z) => {
    const giro = atan2(x, z), lejos = radial(x, z), ala = 0.44 + 0.055 * sin(giro * 2 + 0.7) + 0.10 * x - 0.13 * lejos * cos(giro);
    let d = max(abs(y - ala) * 0.85 - 0.026, lejos - 0.90 - 0.04 * sin(giro * 3));
    d = juntar(d, cono(x, y, z, 0, 0.50, -0.02, 0.05, 0.78, -0.05, 0.49, 0.33), 0.05);
    return juntar(d, cono(x, y, z, 0.05, 0.78, -0.05, 0.22, 1.02, -0.10, 0.30, 0.08), 0.12);
  };
  const cinta = (x, y, z) => aro(x - 0.012, y - 0.585 - 0.06 * x, z + 0.03, 0.485, 0.480, 0.040, 0.020);
  const faseOdin = (x, y) => (x * 1.1 + 0.045 * sin(y * 13 + 1)) * 19 * finura + 0.8;
  const barbaOdin = (x, y, z) => {
    const ax = abs(x);
    let d = elipsoide(x, y + 0.44, z - 0.18, 0.44, 0.36, 0.38);
    d = juntar(d, cono(x, y, z, 0, -0.62, 0.26, 0.02, -1.04, 0.28, 0.29, 0.10), 0.16);
    d = juntar(d, elipsoide(ax - 0.45, y + 0.10, z - 0.12, 0.11, 0.38, 0.20), 0.12);
    return conSurcos(d, 0.055, faseOdin, x, y);
  };

  // ---- Anubis: el chacal, con su tocado a rayas. Pesa lo que encuentra ----

  const chacal = (sx, y, z) => {
    const x = abs(sx);
    let d = elipsoide(x, y - 0.24, z - 0.00, 0.365, 0.38, 0.44);
    d = juntar(d, cono(x, y, z, 0, 0.12, 0.34, 0, -0.13, 1.06, 0.200, 0.078), 0.14);          // el hocico
    d = juntar(d, elipsoide(x, y + 0.075, z - 1.130, 0.060, 0.044, 0.046), 0.03);
    d = juntar(d, cono(x, y, z, 0, -0.11, 0.30, 0, -0.290, 0.93, 0.130, 0.046), 0.015);       // la quijada
    d = juntar(d, cono(x, y, z, 0.08, 0.320, 0.420, 0.31, 0.390, 0.26, 0.055, 0.040), 0.05);
    d = quitar(d, elipsoide(x - 0.225, y - 0.225, z - 0.47, 0.130, 0.068, 0.15), 0.03);
    return min(d, elipsoide(x - 0.215, y - 0.222, z - 0.315, 0.110, 0.056, 0.080));
  };
  const orejas = (x, y, z) => {
    x = abs(x);
    const u = x - 0.235 - 0.16 * (y - 0.48), v = (y - 0.72) / 0.40, ancho = 0.115 * sqrt(max(0.02, 1 - abs(v) ** 1.7)) * (1 - 0.35 * v);
    let d = max((abs(u) - ancho) * 0.8, abs(z + 0.04) - 0.055, abs(y - 0.72) - 0.36);
    return max(d, -max((abs(u) - ancho * 0.52) * 0.8, 0.02 - z - 0.04, abs(y - 0.68) - 0.26));
  };
  const nemes = (x, y, z) => {
    const ax = abs(x);
    let d = elipsoide(x, y - 0.24, z + 0.12, 0.60, 0.56, 0.48);
    d = juntar(d, cono(ax, y, z, 0.50, 0.12, 0.00, 0.44, -0.40, 0.12, 0.170, 0.150), 0.12);
    d = juntar(d, cono(ax, y, z, 0.42, -0.42, 0.14, 0.35, -1.02, 0.22, 0.150, 0.130), 0.05);
    return max(d, -elipsoide(x, y - 0.10, z - 0.50, 0.385, 0.50, 0.60));
  };
  const collar = (x, y, z) => elipsoide(x, y + 1.10, z - 0.02, 0.62, 0.36, 0.36);

  /* El golpe de cada uno, el que sale del ojo. `quiebro`: cuánto se aparta de la recta en cada vuelta, de los tramos largos a los
     cortos. `letras`: de qué está hecho por dentro. `mece`: si ondea, cuánto y cuántas veces. `arma`: lo que saca con un fallo crítico,
     trazo a trazo: cuándo empieza, en segundos, y de dónde a dónde va, con el dios en el centro y el halo a distancia uno. */
  const RAYO = { quiebro: [0.46, 0.60, 0.62, 0.50, 0.30], letras: "@W#@", grueso: 1, ramas: 2 };

  return {
    NOMBRES: ["zeus", "kratos", "poseidon", "hades", "atenea", "odin", "anubis"],
    MATERIA,
    RAYO,
    afinar(cuanto) { finura = cuanto; },
    reunir,
    zeus: {
      clima: "lluvia", golpe: { ...RAYO, arma: [[0, 1.25, -1.6, 0.12, -0.55], [0.12, -1.25, -1.6, -0.12, -0.55]] }, // dos rayos que bajan a la vez
      ojo: { x: -0.225, y: 0.172, z: 0.50, r: 0.165 },
      piezas: [pieza(rostro, ESFERA_ROSTRO), pieza(melena, [0, 0.25, 0, 0.98], 1.35, MATERIA.pelo, faseMelena), pieza(barba, [0, -0.40, 0.14, 0.82], 1.45, MATERIA.pelo, faseBarba),
        BIGOTE, pieza(laurel, [0, 0.55, 0.18, 0.95], 1.3, MATERIA.oro)],
    },
    kratos: {
      clima: "ascuas", golpe: { quiebro: [0.30, 0.10, 0.06, 0.05, 0.04], letras: "0=0=", grueso: 1.15, ramas: 0,
        arma: [[0, -1.2, -0.85, 1.2, 0.8], [0.16, 1.2, -0.85, -1.2, 0.8]] }, // las dos hojas, cruzadas
      ojo: { x: -0.222, y: 0.158, z: 0.50, r: 0.150 },
      piezas: [pieza(cabezaKratos, ESFERA_ROSTRO, 1.08), pieza(barbaKratos, [0, -0.38, 0.22, 0.72], 1.15, MATERIA.pelo, faseKratos), pieza(bigoteKratos, [0, -0.30, 0.56, 0.38], 1.25, MATERIA.pelo, faseBigote),
        pieza(cuello(0.36), [0, -0.95, -0.1, 1.3], 0.85)],
      materia: (cual, x, y, z) => {
        if (cual === 0 && y > -0.12 && y < 0.50 && z > 0.2 && cicatriz(x, y) < 0.016) return MATERIA.marca;
        return (cual === 0 && pintado(x, y, z)) || (cual === 3 && x > 0.10 && x < 0.30) ? MATERIA.pintura : undefined;
      },
    },
    kratos_joven: {
      clima: "ascuas", golpe: { quiebro: [0.30, 0.10, 0.06, 0.05, 0.04], letras: "0=0=", grueso: 1.15, ramas: 0,
        arma: [[0, -1.2, -0.85, 1.2, 0.8], [0.16, 1.2, -0.85, -1.2, 0.8]] },
      ojo: { x: -0.222, y: 0.158, z: 0.50, r: 0.150 },
      piezas: [pieza(cabezaKratosJoven, ESFERA_ROSTRO, 1.12), pieza(cuello(0.34), [0, -0.95, -0.1, 1.3], 0.90),
        pieza(arnesKratos, [0.1, -0.95, 0.16, 0.85], 0.96, MATERIA.metal)],
      materia: (cual, x, y, z) => {
        if (cual === 0 && y > -0.14 && y < 0.52 && z > 0.18 && cicatriz(x, y) < 0.016) return MATERIA.marca;
        return ((cual === 0 || cual === 1) && pintadoJoven(x, y, z)) ? MATERIA.pintura : undefined;
      },
    },
    poseidon: {
      clima: "olas", golpe: { quiebro: [0.20, 0.10, 0.06, 0.10, 0.16], letras: "~S~&", grueso: 1.35, ramas: 3, mece: [2.6, 3],
        arma: [[0, 0, 1.5, 0, -1.2], [0.12, -0.45, -0.35, 0.45, -0.35], [0.18, -0.45, -0.35, -0.45, -1.05], [0.18, 0.45, -0.35, 0.45, -1.05]] }, // el tridente
      ojo: { x: -0.225, y: 0.172, z: 0.50, r: 0.165 },
      piezas: [pieza(rostro, ESFERA_ROSTRO), pieza(melenaMar, [0, 0.02, 0, 1.06], 1.30, MATERIA.pelo, faseMar), pieza(barbaMar, [0, -0.48, 0.18, 0.76], 1.45, MATERIA.pelo, faseBarbaMar),
        BIGOTE, pieza(coronaMar, [0, 0.72, 0, 0.78], 1.3, MATERIA.oro), pieza(tridente, [0.770, -0.14, 0.26, 0.92], 1.25, MATERIA.oro)],
    },
    hades: {
      clima: "animas", golpe: { quiebro: [0.36, 0.20, 0.10, 0.06, 0.05], letras: "$8S&", grueso: 1.2, ramas: 1, mece: [3.4, 2],
        arma: [[0, -0.8, 1.4, -0.5, -0.9], [0.1, 0.8, 1.4, 0.5, -0.9], [0.2, 0, 1.5, 0, -1.15]] }, // tres almas que suben
      ojo: { x: -0.228, y: 0.168, z: 0.46, r: 0.150 },
      piezas: [pieza(rostro, ESFERA_ROSTRO, 0.30), pieza(yelmoHades, [0, 0.10, 0.06, 0.92], 1.15, MATERIA.metal), pieza(coronaHades, [0, 0.82, 0, 0.72], 1.35, MATERIA.oro),
        pieza(barbaHades, [0, -0.66, 0.24, 0.50], 1.2, MATERIA.pelo, faseHades), pieza(cuello(0.30), [0, -0.95, -0.1, 1.3], 0.55)],
      materia: (cual, x, y, z) => (cual === 1 && z > 0.1 && (abertura(abs(x), y, z) < 0.050 || (y > 0.26 && y < 0.47 && abs(y - 0.300 - 0.27 * (abs(x) - 0.03)) < 0.045)) ? MATERIA.oro : undefined),
    },
    atenea: {
      clima: "telar", golpe: { quiebro: [0, 0, 0, 0, 0.02], letras: "/#/H", grueso: 0.80, ramas: 0,
        arma: [[0, -1.45, 0.95, 1.4, -0.9], [0.16, 1.4, -0.9, 0.98, -0.92], [0.16, 1.4, -0.9, 1.18, -0.52]] }, // la lanza, con su punta
      ojo: { x: -0.212, y: 0.176, z: 0.49, r: 0.158 },
      piezas: [pieza(caraAtenea, ESFERA_ROSTRO, 1.05), pieza(cascoAtenea, [0, 0.46, 0, 0.72], 1.15, MATERIA.metal), pieza(cimera, [0, 0.60, -0.06, 0.92], 1.3, MATERIA.crin, faseCrin),
        pieza(rizos, [0, -0.28, 0, 1.0], 1.35, MATERIA.pelo, faseRizos), pieza(cuello(0.20), [0, -0.95, -0.1, 1.3], 0.95), pieza(egida, [0, -1.18, 0, 0.90], 1.2, MATERIA.oro)],
      pose: 0.16,
      materia: (cual, x, y, z) => { // el filo de la visera
        const borde = 0.60 - 0.26 * abs(x);
        return cual === 1 && z > 0.12 && y < borde + 0.045 ? MATERIA.oro : undefined;
      },
    },
    odin: {
      clima: "nieve", golpe: { quiebro: [0.62, 0.78, 0.06, 0, 0], letras: "X#XK", grueso: 0.95, ramas: 3,
        arma: [[0, 0, 1.4, 0, -1.15], [0.14, 0, -1.15, -0.6, -0.45], [0.14, 0, -1.15, 0.6, -0.45]] }, // la runa de la lanza
      ojo: { x: -0.225, y: 0.172, z: 0.50, r: 0.165 },
      piezas: [pieza(rostroOdin, ESFERA_ROSTRO), pieza(sombrero, [0, 0.62, 0, 1.02], 1.0, MATERIA.metal), pieza(cinta, [0, 0.58, 0, 0.55], 1.3, MATERIA.oro),
        pieza(barbaOdin, [0, -0.46, 0.18, 0.80], 1.45, MATERIA.pelo, faseOdin), BIGOTE],
    },
    anubis: {
      clima: "arena", golpe: { quiebro: [0.10, 0.06, 0.10, 0.16, 0.30], letras: ":;:%", grueso: 1.5, ramas: 1, mece: [4.2, 1.5],
        arma: [[0, 0, 1.4, 0, -0.85], [0.12, -0.95, -0.55, 0.95, -1.1], [0.2, -0.95, -0.55, -0.95, 0.35], [0.2, 0.95, -1.1, 0.95, -0.25]] }, // la balanza, que se inclina
      ojo: { x: -0.222, y: 0.224, z: 0.385, r: 0.125 }, fondo: 1.25, pose: 0.42, vistas: [[1.05, 0], [-1.05, 0]],
      piezas: [pieza(chacal, [0, 0.10, 0.35, 0.98], 1.25, MATERIA.noche), pieza(orejas, [0, 0.72, 0, 0.62], 1.25, MATERIA.noche), pieza(nemes, [0, -0.15, 0, 1.15], 0.85),
        pieza(collar, [0, -1.10, 0, 0.66], 1.1), pieza(cuello(0.24), [0, -0.95, -0.1, 1.3], 0.45, MATERIA.noche)],
      materia: (cual, x, y, z) => {
        if (cual === 2) return resto((abs(x) < 0.30 || y > 0.45 ? radial(x, y - 0.1) : y + 0.25 * abs(x)) * 7.2) < 0.5 ? MATERIA.oro : undefined;
        if (cual === 3) return resto(radial(x / 0.62, (y + 1.10) / 0.36) * 5) < 0.55 ? MATERIA.oro : undefined;
        if (cual === 0) return z > 0.1 && ((abs(y - 0.335) < 0.030 && abs(x) > 0.10) || (y < 0.20 && y > 0.02 && abs(abs(x) - 0.30 - 0.25 * (0.20 - y)) < 0.026)) ? MATERIA.oro : undefined; // la ceja y la lágrima de Horus
      },
    },
  };
})();
