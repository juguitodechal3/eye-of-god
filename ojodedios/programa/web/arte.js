"use strict";
/* El dibujo del programa: un dios, con un solo ojo vivo, dentro de un halo que cuenta el escaneo. Todo son letras.

   Se esculpe una vez (dioses.js) y queda hecho una nube de puntos. Girarlos y darles luz cuesta un milisegundo: por eso se
   mueve al paso de la pantalla y no a saltos. */
const Arte = (() => {
  const ALFABETO = Array.from({ length: 95 }, (_, i) => String.fromCharCode(32 + i)).join("") + "αβγδεζηθικλμνξπρσςτυφχψωΓΔΘΛΞΠΣΦΨΩ"; // cada letra es su puesto aquí, más 32
  const codigos = (texto) => Uint8Array.from(texto, (l) => ALFABETO.indexOf(l) + 32);
  /* Lo que escriba cualquiera, con las letras que hay: sin acentos, y las griegas que son como las nuestras, con las nuestras. */
  const GRIEGAS = "ΑΒΕΖΗΙΚΜΝΟΡΤΥΧο", LATINAS = "ABEZHIKMNOPTYXo";
  let escrito = "", cifrado = null;
  const cifrar = (texto) => {
    if (texto !== escrito) [escrito, cifrado] = [texto, codigos(texto.normalize("NFD").replace(/\p{M}/gu, "").replace(/[ΑΒΕΖΗΙΚΜΝΟΡΤΥΧο]/g, (l) => LATINAS[GRIEGAS.indexOf(l)]))];
    return cifrado;
  };
  /* Con qué se dibuja, de menos a más tinta (ordenado por peso visual). Con Bayer 4×4 se evitan bandas planas. */
  const TONOS = {
    codigo: codigos(" .,:;itcxosa#8%@"),
    griego: codigos(" .,:~+ιτλεαπξψΩΦ"),
    binario: codigos(" .,:;00101101011"),
  };
  const HEBRAS = codigos("|//~~--~~\\\\|"); // un trazo cada 15 grados, según hacia dónde apunta
  const BAYER = Float32Array.from([
    0, 8, 2, 10,
    12, 4, 14, 6,
    3, 11, 1, 9,
    15, 7, 13, 5,
  ], (v) => v / 16 - 0.5);
  /* Dónde abre la boca cada escultura (unidades de dioses.js). Hades no abre boca: exhala niebla espectral. */
  const BOCAS = {
    zeus: { x: 0, y: -0.33, z: 0.63, rx: 0.145, ry: 0.060 },
    kratos: { x: 0, y: -0.315, z: 0.64, rx: 0.140, ry: 0.058 },
    kratos_joven: { x: 0, y: -0.312, z: 0.63, rx: 0.150, ry: 0.062 },
    poseidon: { x: 0, y: -0.33, z: 0.62, rx: 0.135, ry: 0.055 },
    hades: { x: 0, y: -0.34, z: 0.64, rx: 0.120, ry: 0.090, espectro: true },
    atenea: { x: 0, y: -0.232, z: 0.56, rx: 0.115, ry: 0.048 },
    odin: { x: 0, y: -0.33, z: 0.62, rx: 0.135, ry: 0.055 },
    anubis: { x: 0, y: -0.165, z: 0.88, rx: 0.110, ry: 0.052 },
  };
  const { sqrt, abs, min, max, floor, round, sin, cos, atan2, exp, PI } = Math;
  const entre = (x, a, b) => min(b, max(a, x));
  const suave = (x) => { x = entre(x, 0, 1); return x * x * (3 - 2 * x); };
  const resto = (x, n) => x - floor(x / n) * n;
  const mezcla = (a, b, k) => a + (b - a) * k;
  const ruido = (a, b = 0) => {
    const n = sin(a * 127.1 + b * 311.7) * 43758.5453;
    return n - floor(n);
  };

  // ---- la nube: lo esculpido, hecho puntos ----

  const unitario = (v) => { const largo = Math.hypot(...v) || 1; return v.map((c) => c / largo); };
  const ALTURA = 2.12; // lo que mide la figura en las unidades de la escultura
  const DATOS = 11; // de cada punto: sitio (3), hacia dónde mira (3), hacia dónde va su mechón (3), claridad y materia
  const DESDE = [[0, 0], [-0.62, 0], [0.62, 0], [0, 0.42], [0, -0.42]]; // giro y cabeceo de cada vista: entre todas no quedan huecos
  const DETALLE = 128; // equilibrio entre detalle de silueta y rapidez en composición (< 10 ms/cuadro)

  /* Se para tras cada fila: así esculpir se reparte y no se nota. Con `fino` por debajo de 1 salen menos mechones y más gordos. */
  function* tallar(cual = "zeus", fino = 1) {
    const { piezas, materia, ojo, clima, golpe, fondo = 0.95, pose = 0, vistas = [] } = Dioses[cual], figura = Dioses.reunir(piezas);
    const filas = DETALLE, columnas = round(filas * 0.86), escala = ALTURA / filas, e = 0.0115;
    const puntos = [], visto = new Uint8Array(columnas * filas);
    for (const [giro, cabeceo] of [...DESDE, ...vistas]) {
      const cg = cos(giro), sg = sin(giro), cc = cos(cabeceo), sc = sin(cabeceo);
      const ix = -cc * sg, iy = -sc, iz = cc * cg; // de la figura a quien mira
      visto.fill(0);
      for (let i = 0; i < puntos.length; i += DATOS) { // lo que ya se ve bien desde aquí no se mide otra vez
        if (puntos[i + 3] * ix + puntos[i + 4] * iy + puntos[i + 5] * iz < 0.45) continue;
        const hondo = puntos[i + 2] * cg - puntos[i] * sg;
        const c = floor((puntos[i] * cg + puntos[i + 2] * sg) / escala + columnas / 2), f = floor(filas / 2 - (puntos[i + 1] * cc + hondo * sc) / escala);
        if (c >= 0 && f >= 0 && c < columnas && f < filas) visto[f * columnas + c] = 1;
      }
      for (let f = 0; f < filas; f++) {
        Dioses.afinar(fino);
        for (let c = 0; c < columnas; c++) {
          const x = (c + 0.5 - columnas / 2) * escala, y = (filas / 2 - f - 0.5) * escala;
          if (visto[f * columnas + c] || x * x + y * y > 1.21) continue;
          const ox = x * cg - y * sc * sg, oy = y * cc, oz = x * sg + y * sc * cg;
          let z = fondo, d = 1;
          for (let n = 0; n < 56 && z > -0.45 && d >= 0.006; n++) {
            d = figura(ox + z * ix, oy + z * iy, oz + z * iz);
            z -= d * 0.80;
          }
          if (d >= 0.016) continue;
          const px = ox + z * ix, py = oy + z * iy, pz = oz + z * iz;
          if (px * px + py * py > 1.17) continue; // no se sale del halo
          const cerca = piezas.map((p) => p.mide(px, py, pz)), aqui = min(...cerca), k = cerca.indexOf(aqui), { mide: parte, fase, tono, materia: suya } = piezas[k];
          const [nx, ny, nz] = unitario([parte(px + e, py, pz) - aqui, parte(px, py + e, pz) - aqui, parte(px, py, pz + e) - aqui]);
          const aire = (lejos) => entre(figura(px + nx * lejos, py + ny * lejos, pz + nz * lejos) / lejos, 0, 1);
          const abierto = (aire(0.10) + aire(0.34)) / 2;
          let mechon = [0, 0, 0];
          if (fase) { // va por la piel de la escultura, a lo largo de donde la fase no cambia
            const p = fase(px, py), gx = fase(px + 0.01, py) - p, gy = fase(px, py + 0.01) - p;
            mechon = unitario([-nz * gy, nz * gx, nx * gy - ny * gx]);
          }
          puntos.push(px, py, pz, nx, ny, nz, ...mechon, tono * (0.05 + 0.95 * abierto * abierto), materia?.(k, px, py, pz) ?? suya);
        }
        yield;
      }
    }
    return { dios: cual, puntos: new Float32Array(puntos), ojo, pose, clima, golpe };
  }
  const esculpir = (cual, fino) => {
    const obra = tallar(cual, fino);
    for (;;) {
      const { done, value } = obra.next();
      if (done) return value;
    }
  };

  // ---- composición: qué letra y qué color va en cada casilla ----

  const QUE = { nada: 0, lluvia: 1, halo: 2, marca: 3, figura: 4, corona: 5, ojo: 6, rayo: 7, rotulo: 8 };
  const LUZ = unitario([-0.48, 0.56, 0.68]), RELLENO = unitario([0.84, -0.02, 0.34]); // clave hueso; contra fría y lateral
  const SEMI = unitario([LUZ[0], LUZ[1], LUZ[2] + 1]); // semivector Blinn-Phong para brillo metálico/oro
  const HALO = 0.85, FIBRAS = 162, HILOS = 512; // el halo va de ahí a 1; en cada hilo cae una gota
  const GRAVES = ["baja", "media", "alta", "critica"]; // si dos marcas caen en la misma fibra, se ve la peor
  const AZAR = Array.from({ length: HILOS }, (_, i) => ruido(i, 3));
  const GOTAS = AZAR.map((_, i) => ({ prisa: 13 + 22 * ruido(i, 5), fase: 400 * ruido(i, 7), cada: 26 + 60 * ruido(i, 11), largo: 2.5 + 6 * ruido(i, 13), fuerza: ruido(i, 17) ** 1.6 }));

  /* Donde se compone una imagen: una hoja por dato, una casilla por letra. Se reutiliza, para no dejar basura que recoger a media
     animación. Si la ventana cambia de tamaño, la nueva hereda lo que ya se veía en la `anterior`. */
  const cuadro = (columnas, filas, forma, anterior) => { // `forma`: el ancho de una casilla entre su alto
    const casillas = columnas * filas, hoja = (Tipo = Float32Array) => new Tipo(casillas);
    const memoria = { tinta: hoja(Uint8Array), hebra: hoja(Uint8Array), letraVista: hoja(Uint8Array), rojoVisto: hoja(), verdeVisto: hoja(), azulVisto: hoja() };
    if (anterior) {
      for (const cual in memoria) {
        for (let f = 0; f < min(filas, anterior.filas); f++) memoria[cual].set(anterior[cual].subarray(f * anterior.columnas, f * anterior.columnas + min(columnas, anterior.columnas)), f * columnas);
      }
    }
    const q = {
      columnas, filas, forma, casillas, letra: hoja(Uint8Array), que: hoja(Uint8Array), rojo: hoja(), verde: hoja(), azul: hoja(), ...memoria,
      donde: "", lejos: hoja(), vuelta: hoja(), azar: hoja(), nubes: hoja(), energia: hoja(), pintada: hoja(Uint32Array),
      postura: null, estatua: { letra: hoja(Uint8Array), que: hoja(Uint8Array), rojo: hoja(), verde: hoja(), azul: hoja() },
      hondo: hoja(), cuantos: hoja(), luz: hoja(), sombra: hoja(), espec: hoja(), borde: hoja(), destello: hoja(), dos: hoja(), seno: hoja(), parte: hoja(Uint8Array),
    };
    const liso = (x, y) => { // ruido sin escalones
      const c = floor(x), f = floor(y), u = suave(x - c), v = suave(y - f);
      return mezcla(mezcla(ruido(c, f), ruido(c + 1, f), u), mezcla(ruido(c, f + 1), ruido(c + 1, f + 1), u), v);
    };
    for (let i = 0; i < casillas; i++) {
      const c = i % columnas, f = floor(i / columnas), x = c * forma / 15, y = f / 9;
      q.azar[i] = ruido(c * 1.7, f * 2.3);
      q.nubes[i] = entre((liso(x, y) * 0.55 + liso(x * 2.3 + 7, y * 2.3) * 0.3 + liso(x * 5 + 3, y * 5) * 0.15 - 0.38) * 2.6, 0, 1);
    }
    return q;
  };
  const poner = (q, i, letra, que, color, fuerza) => {
    q.letra[i] = letra;
    q.que[i] = que;
    q.rojo[i] = color[0] * fuerza;
    q.verde[i] = color[1] * fuerza;
    q.azul[i] = color[2] * fuerza;
  };
  const alumbrar = (q, i, color, fuerza) => { // luz de más sobre lo que ya hay
    q.rojo[i] += color[0] * fuerza;
    q.verde[i] += color[1] * fuerza;
    q.azul[i] += color[2] * fuerza;
  };
  const conTinta = (cuanta) => TONOS.codigo[entre(floor(cuanta * 15) + 1, 1, 15)]; // de 0 a 1

  /* El tiempo que hace alrededor de cada dios: la letra que toca en una casilla y, en `fuerza`, cuánto brilla. Todo sale de dónde está y
     de qué hora es, sin guardar nada. */
  const soplo = { fuerza: 0, tibio: 0 }; // `tibio`: cuánto tiene del color de sus joyas en vez del de la tormenta
  const GRECA = ["+-------+   ", "|       |   ", "|   +---+   ", "|           ", "+-----------"]; // como sale del telar
  const TIEMPOS = {
    lluvia(c, f, t, forma) {
      const gota = GOTAS[(c + floor(f * 0.54 * forma)) % HILOS], detras = resto(t * gota.prisa + gota.fase - f, gota.cada);
      soplo.fuerza = detras > 4 * gota.largo ? 0 : (detras < 1 ? 1 : exp((1 - detras) / gota.largo)) * gota.fuerza;
      return detras < 1.6 ? 124 : 47;
    },
    ascuas(c, f, t) { // suben, se mecen y se apagan; entre ellas cae ceniza
      const hilo = (c + floor(2.6 * sin(f * 0.13 + t * 0.9 + c * 0.05)) + HILOS) % HILOS, a = GOTAS[hilo], sube = resto(t * a.prisa * 0.42 + a.fase + f, a.cada * 0.40);
      if (sube < 1.0) { soplo.fuerza = 0.35 + 0.75 * a.fuerza; soplo.tibio = 1; return "*'.,"[floor(a.fase) % 4].charCodeAt(0); }
      if (sube < 2.6 && a.fuerza > 0.25) { soplo.fuerza = 0.22 * a.fuerza; soplo.tibio = 1; return 46; }
      const b = GOTAS[(c * 7 + 91) % HILOS], cae = resto(t * b.prisa * 0.16 + b.fase - f, b.cada * 0.6);
      soplo.fuerza = cae < 1 ? 0.18 + 0.35 * b.fuerza : 0;
      return b.fase % 3 < 1 ? 58 : 46;
    },
    olas(c, f, t, forma) { // la luz del sol vista desde el fondo
      const x = c * forma, a = sin(x * 0.21 + t * 0.55 + 1.7 * sin(f * 0.17 - t * 0.31)), b = sin(f * 0.33 - x * 0.12 + t * 0.42 + 1.5 * sin(x * 0.11 + t * 0.23)), brilla = 0.55 + 0.45 * sin(x * 0.09 - f * 0.07 + t * 0.6), red = 1 - abs(a + b) * 3.4;
      soplo.fuerza = red > 0 ? red * brilla : 0;
      return red > 0.55 ? 126 : red > 0.25 ? 45 : 46;
    },
    animas(c, f, t, forma) { // jirones que suben y se retuercen
      const x = c * forma, hilera = floor(x / 7.5), a = GOTAS[(hilera * 13 + 5) % HILOS], y = f + t * (2.2 + a.prisa * 0.10), vaiven = 2.3 * sin(y * 0.17 + a.fase) + 1.1 * sin(y * 0.41 + a.fase * 2 + t * 0.5);
      const lejos = abs(x - (hilera + 0.5) * 7.5 - vaiven), grueso = 0.75 + 0.7 * sin(y * 0.09 + a.fase * 3), va = cos(y * 0.17 + a.fase);
      soplo.fuerza = lejos < grueso ? (0.25 + 0.75 * a.fuerza) * (1 - lejos / grueso) ** 0.6 * entre(0.5 + 0.8 * sin(y * 0.061 + a.fase), 0, 1) : 0;
      return va > 0.45 ? 41 : va < -0.45 ? 40 : 124;
    },
    telar(c, f, t, forma) { // cenefas apenas visibles; la luz las recorre como la lanzadera, una hacia cada lado
      const banda = floor(f / 8), fila = f - banda * 8, letra = fila < 5 ? GRECA[fila].charCodeAt((c + banda * 5) % 12) : 32;
      const va = resto((banda % 2 ? -1 : 1) * c * forma - t * (15 + 9 * AZAR[banda]) + 300 * AZAR[banda + 9], 105);
      soplo.fuerza = letra === 32 ? 0 : 0.10 + 0.85 * exp((va - 105) * 0.055) + 0.5 * exp(-va * 0.5);
      return letra;
    },
    nieve(c, f, t) {
      for (let capa = 0; capa < 2; capa++) { // la de cerca, más gorda y más deprisa
        const a = GOTAS[(c + floor((3.4 - capa) * sin(f * 0.07 + t * (0.5 + capa * 0.2) + capa * 2)) + floor(f * 0.22) + capa * 201 + HILOS) % HILOS], cae = resto(t * a.prisa * (0.34 - capa * 0.14) + a.fase - f, a.cada * 0.34);
        if (cae < 1 && a.fuerza > 0.06) { soplo.fuerza = (0.45 + 0.65 * a.fuerza) * (1 - capa * 0.5); return capa ? 46 : "*.o'"[floor(a.fase) % 4].charCodeAt(0); }
      }
      soplo.fuerza = 0;
      return 46;
    },
    arena(c, f, t) { // rachas a ras de duna
      const a = GOTAS[(f * 3 + 17) % HILOS], b = GOTAS[(f * 5 + 301) % HILOS], racha = 0.35 + 0.65 * sin(t * 0.7 + f * 0.05) ** 2, sitio = c + 1.5 * sin(f * 0.6);
      const uno = resto(t * a.prisa * 2.1 + a.fase - sitio, 26 + a.cada * 0.8), otro = resto(t * b.prisa * 1.2 + b.fase - sitio, 15 + b.cada * 0.5), largo = 3 + a.largo * 2.2;
      const v = max(uno < largo ? (1 - uno / largo) * (0.35 + a.fuerza) : 0, otro < 3 ? 0.6 * (0.3 + b.fuerza) : 0) * racha;
      soplo.fuerza = v;
      return v > 0.62 ? 126 : v > 0.36 ? 45 : v > 0.2 ? 58 : 46;
    },
  };

  /* Lo que rodea al dios: su tiempo, el halo con sus marcas y la onda que sale del ojo. */
  const cielo = (q, e, tinte) => {
    const { columnas, filas, forma, lejos, vuelta, azar, nubes } = q, { c: cx, f: cy, radio } = e.lugar, t = e.tiempo;
    if (q.donde !== `${cx} ${cy} ${radio}`) {
      q.donde = `${cx} ${cy} ${radio}`;
      for (let i = 0; i < q.casillas; i++) {
        const dx = (i % columnas + 0.5 - cx) * forma, dy = floor(i / columnas) + 0.5 - cy;
        lejos[i] = sqrt(dx * dx + dy * dy) / radio;
        vuelta[i] = (atan2(dx, -dy) / (2 * PI) + 1) % 1;
      }
    }
    const sectores = e.sectores?.length ? e.sectores : [{ estado: "calma" }], texto = cifrar(e.texto || "eyeofgod ");
    const { lluvia = 0, halo = 1, destello = 0, marea = 0, despejado = 0, onda, orilla = q } = e, borde = 1.02 + 0.10 * halo;
    const hace = TIEMPOS[e.clima ?? e.nube?.clima ?? "lluvia"], marcas = new Map();
    for (const m of e.marcas ?? []) {
      const fibra = floor(m.lugar * FIBRAS) % FIBRAS;
      if (!(GRAVES.indexOf(marcas.get(fibra)?.severidad) > GRAVES.indexOf(m.severidad))) marcas.set(fibra, m);
    }
    for (let i = 0, f = 0; f < filas; f++) {
      for (let c = 0; c < columnas; c++, i++) {
        const r = lejos[i];
        if (r < HALO && !despejado && !onda) continue;
        const v = vuelta[i], fibra = floor(v * FIBRAS), suerte = AZAR[fibra], marca = r >= HALO ? marcas.get(fibra) : undefined;
        if (marca && r < HALO + 0.31 * (marca.crece ?? 1)) {
          poner(q, i, 35, QUE.marca, tinte[marca.severidad], 1);
          continue;
        }
        const letra = texto[resto(floor((r - HALO) * radio * 1.4 + marea * (0.4 + suerte)) + floor(suerte * 97), texto.length)];
        const vale = letra > 32 ? letra : 0;
        const encendido = halo >= 1 ? 1 : entre((halo * 1.25 - v) / 0.25, 0, 1); // al aparecer, se dibuja dando la vuelta
        if (r >= HALO && r <= 1 && encendido > 0) {
          const donde = v * sectores.length, s = sectores[floor(donde)], dentro = donde - floor(donde);
          if (sectores.length > 1 && (dentro < 0.035 || dentro > 0.965)) continue;
          if (s.estado === "calma") { // sin nada en marcha, una luz le da la vuelta despacio
            const ola = resto(v - t * 0.045 + 0.06 * sin(t * 0.7 + r * 9), 1), cerca = exp(-ola * 5.5) + exp(-(1 - ola) * 26);
            if (vale) {
              poner(q, i, vale, QUE.halo, tinte.tormenta, encendido * (0.42 + 0.45 * suerte) * (1 - 0.5 * cerca));
              alumbrar(q, i, tinte.iris, encendido * cerca * (0.35 + 0.65 * suerte));
            }
          } else if (s.estado === "hecha") { if (vale) poner(q, i, vale, QUE.halo, tinte.tinta, encendido * (0.42 + 0.50 * suerte)); }
          else if (s.estado === "curso" && dentro < s.avance) { if (vale) poner(q, i, vale, QUE.halo, tinte.iris, encendido * (0.45 + 0.60 * suerte)); }
          else if (s.estado === "curso") { if (vale) poner(q, i, vale, QUE.halo, tinte.iris, encendido * 0.55 * ruido(fibra, floor(t * 9))); }
          else if (s.estado === "error") poner(q, i, 120, QUE.halo, tinte.fantasma, encendido);
          else if (s.estado === "espera") { if (vale) poner(q, i, vale, QUE.halo, tinte.tormenta, encendido * (0.30 + 0.34 * suerte)); }
          else if (suerte > 0.62) poner(q, i, 46, QUE.halo, tinte.tinta, encendido * 0.22); // no toca o se omitió
          if (encendido < 1 && q.letra[i]) alumbrar(q, i, tinte.oro, 3 * encendido * (1 - encendido));
        } else if (lluvia > 0) {
          const velo = mezcla(suave((r - borde) / 0.22) * entre((orilla.columnas - c) / 22, 0, 1) * entre((orilla.filas - f) / 9, 0, 1), 1, despejado);
          if (velo > 0) {
            soplo.tibio = 0;
            const cual = hace(c, f, t, forma), cae = soplo.fuerza * lluvia, claro = nubes[i] * (0.15 * lluvia + destello), fuerza = (cae > claro ? cae : claro) * velo;
            if (fuerza > 0.07) {
              poner(q, i, cae > claro ? cual : conTinta(claro * 0.8), QUE.lluvia, cae > claro && soplo.tibio ? tinte.brasa : tinte.tormenta, fuerza);
              if (destello > 0.02) alumbrar(q, i, tinte.sombra, fuerza * destello * 0.6);
            }
          }
        }
        if (onda) {
          const d = (r - onda.r) / 0.09, fuerza = onda.fuerza * exp(-d * d) * (0.45 + 0.55 * azar[i]);
          if (fuerza > 0.06) {
            if (!q.letra[i]) poner(q, i, vale || 46, QUE.lluvia, tinte.iris, 0);
            alumbrar(q, i, tinte.iris, fuerza);
          }
        }
      }
    }
  };

  /* La nube vista desde una postura: a qué casilla va cada punto, su luz directa, contra, brillo especular y borde Fresnel. */
  const girar = (q, { puntos: nube }, { c: cx, f: cy, alto }, giro, cabeceo, foco) => {
    const { columnas, filas, hondo, cuantos, luz, sombra, espec, borde, destello, dos, seno, parte } = q;
    hondo.fill(-9);
    cuantos.fill(0);
    const cg = cos(giro), sg = sin(giro), cc = cos(cabeceo), sc = sin(cabeceo), porFila = alto / ALTURA, porColumna = porFila / q.forma;
    const [l0, l1, l2] = LUZ, [r0, r1, r2] = RELLENO, [h0, h1, h2] = SEMI, [d0, d1, d2] = foco?.desde ?? LUZ, fuerza = foco?.fuerza ?? 0, JUNTOS = 0.05;
    for (let i = 0; i < nube.length; i += DATOS) {
      const nx = nube[i + 3], ny = nube[i + 4], nz = nube[i + 5], nh = nz * cg - nx * sg, vz = nh * cc - ny * sc;
      if (vz < 0.02) continue; // da la espalda
      const px = nube[i], py = nube[i + 1], ph = nube[i + 2] * cg - px * sg, z = ph * cc - py * sc;
      const c = floor(cx + (px * cg + nube[i + 2] * sg) * porColumna), f = floor(cy - (py * cc + ph * sc) * porFila);
      if (c < 0 || f < 0 || c >= columnas || f >= filas) continue;
      const k = f * columnas + c;
      if (z < hondo[k] - JUNTOS) continue; // lo tapa otro
      if (z > hondo[k] + JUNTOS) cuantos[k] = luz[k] = sombra[k] = espec[k] = borde[k] = destello[k] = dos[k] = seno[k] = 0;
      if (z > hondo[k]) { hondo[k] = z; parte[k] = nube[i + 10]; }
      const vx = nx * cg + nz * sg, vy = ny * cc + nh * sc, claro = nube[i + 9]; // la luz no gira con la cabeza
      const directa = max(0, l0 * vx + l1 * vy + l2 * vz), detras = max(0, r0 * vx + r1 * vy + r2 * vz);
      const medio = max(0, h0 * vx + h1 * vy + h2 * vz), rebote = max(0, -vy * 0.8 + vz * 0.35);
      const fv = 1 - min(1, vz), fres = fv * fv * entre(0.45 + 0.50 * abs(vx) + 0.45 * max(0, vy), 0.35, 1.25);
      const m2 = medio * medio, m4 = m2 * m2;
      cuantos[k]++;
      luz[k] += claro * (0.04 + 0.80 * directa * directa + 0.16 * directa + 0.08 * rebote);
      sombra[k] += claro * (0.68 * detras * detras + 0.10 * rebote);
      espec[k] += claro * (m4 * m4 * m4 * m4 * 1.15 + m4 * medio * 0.20);
      borde[k] += max(0.28, claro) * fres;
      if (fuerza) { const fc = max(0, d0 * vx + d1 * vy + d2 * vz); destello[k] += claro * fuerza * fc * fc; }
      const tx = nube[i + 6], ty = nube[i + 7], tz = nube[i + 8], u = tx * cg + tz * sg, v = ty * cc + (tz * cg - tx * sg) * sc;
      dos[k] += v * v - u * u; // con el ángulo doble, un trazo y el contrario no se anulan
      seno[k] += 2 * u * v;
    }
  };

  /* El dios esculpido: Bayer 4×4 suave, brillo especular metálico, luz de borde Fresnel, contornos de silueta y pulso crítico. */
  const grabar = (q, { forja = 1, tiempo, letras = "codigo", emocion = 0 }, tinte, lugar) => {
    const { columnas, filas, forma, estatua, cuantos, hondo, luz, sombra, espec, borde, destello, dos, seno, parte, tinta, hebra, azar } = q;
    estatua.letra.fill(0);
    const oro = tinte.oro, relamp = tinte.relampago, crit = tinte.critica, iris = tinte.iris, color = [0, 0, 0];
    const de = tinte.materias, tonos = TONOS[letras], cifras = letras === "binario", griego = letras === "griego";
    const pulso = emocion > 0.02 ? emocion * (0.72 + 0.28 * sin(tiempo * 7.5)) : 0;
    for (let i = 0; i < q.casillas; i++) {
      const n = cuantos[i];
      if (!n) { tinta[i] = 0; continue; }
      const c = i % columnas, f = floor(i / columnas);
      const { propia, otra, pelo, corona, viva, metal = 0, oscura = 0 } = de[parte[i]];
      const a = luz[i] / n, b = sombra[i] / n, d = destello[i] / n;
      const sp = (espec[i] / n) * (corona ? 0.90 : metal ? 0.68 : oscura ? 0.62 : pelo ? 0.14 : 0.16);
      const br = (borde[i] / n) * (oscura ? 1.05 : corona || metal ? 0.95 : 0.72);
      // Detección de silueta y saltos bruscos de profundidad frente a los 4 vecinos.
      const z0 = hondo[i];
      const vIzq = c > 0 && cuantos[i - 1] > 0, vDer = c + 1 < columnas && cuantos[i + 1] > 0;
      const vArr = f > 0 && cuantos[i - columnas] > 0, vAba = f + 1 < filas && cuantos[i + columnas] > 0;
      const zIzq = vIzq ? hondo[i - 1] : z0 - 0.55, zDer = vDer ? hondo[i + 1] : z0 - 0.55;
      const zArr = vArr ? hondo[i - columnas] : z0 - 0.55, zAba = vAba ? hondo[i + columnas] : z0 - 0.55;
      const silueta = !vIzq || !vDer || !vArr || !vAba;
      const salto = max(z0 - zIzq, z0 - zDer, z0 - zArr, z0 - zAba);
      const esFilo = silueta || (salto > 0.25 && br > 0.28);

      const luzBorde = br * (0.56 + (esFilo ? 0.44 : 0.0) + pulso * 0.85);
      const todo = a + b + d + sp + luzBorde * 0.72 + 1e-4;
      const crudo = min(1, (a + b + d + sp * 0.85 + luzBorde * 0.56) ** (oscura ? 0.74 : 0.82));
      const contraste = suave(entre((crudo - 0.03) / 0.97, 0, 1)) * 0.20 + crudo * 0.80;
      const brillo = min(1, max(contraste, silueta ? 0.34 + br * 0.40 + pulso * 0.30 : 0));
      if (brillo < 0.072 && !silueta) { tinta[i] = 0; continue; }

      const tBorde = pulso > 0.05 ? crit : corona ? oro : oscura ? iris : metal ? relamp : iris;
      for (let k = 0; k < 3; k++) {
        color[k] = (
          a * propia[k] +
          b * otra[k] +
          d * oro[k] +
          sp * (corona ? relamp[k] : propia[k] * 0.4 + relamp[k] * 0.6) +
          luzBorde * 0.68 * (silueta && pulso > 0.05 ? mezcla(oro[k], crit[k], 0.7) : tBorde[k])
        ) / todo;
      }

      let letra, fuerza;
      if (silueta && !cifras && !griego && br > 0.30) {
        const gx = zDer - zIzq, gy = (zAba - zArr) * 0.85;
        const ang = resto(atan2(gy, gx) + PI, PI);
        const trazo = ang < 0.42 || ang > 2.72 ? 124 : ang < 1.15 ? 47 : ang < 2.0 ? (gy < 0 ? 95 : 45) : 92; // | / _ - \
        if (tinta[i] < 16 || abs(tinta[i] - (20 + (trazo & 7))) > 0) tinta[i] = tinta[i] >= 16 ? tinta[i] : trazo;
        letra = tinta[i] >= 16 ? tinta[i] : trazo;
        fuerza = min(1.08, 0.46 + br * 0.62 + sp * 0.35 + pulso * 0.35);
      } else if (pelo && brillo < (cifras ? 0.24 : 0.56)) {
        const hacia = resto(atan2(seno[i], dos[i]) / 2 / (PI / 12), 12);
        if (abs(resto(hacia - hebra[i] + 6, 12) - 6) > 0.72) hebra[i] = round(hacia) % 12;
        letra = HEBRAS[hebra[i]];
        fuerza = 0.20 + 0.78 * (brillo / 0.56) ** 1.18 + sp * 0.32;
      } else {
        const dither = BAYER[(f & 3) * 4 + (c & 3)] * (cifras ? 0.42 : 0.48);
        const nivel = entre(brillo ** 0.82 * 14.2 + dither, 0.1, 14.99);
        if (tinta[i] >= 16 || abs(nivel + 0.5 - tinta[i]) > 0.75) tinta[i] = floor(nivel) + 1;
        letra = tonos[tinta[i]];
        if (esFilo && !cifras && !griego && salto > 0.44 && br > 0.38 && brillo > 0.32) {
          letra = abs(zDer - zIzq) > abs(zAba - zArr) ? 124 : 45;
        }
        fuerza = cifras ? 0.16 + 0.94 * brillo : 0.22 + 0.88 * brillo ** 0.74;
        if (cifras && tinta[i] > 5) letra = 48 + ((azar[i] + (c + f) * 0.37) % 1 > 0.46 ? 1 : 0);
        if (sp > 0.35) fuerza = min(1.12, fuerza + sp * 0.30);
      }
      if (forja < 1) { // recién forjado sale al rojo blanco, y se enfría
        const x = (c + 0.5 - lugar.c) * forma, y = f + 0.5 - lugar.f + lugar.alto * 0.40;
        const calor = 1 - (forja * 1.55 - sqrt(x * x + y * y) / lugar.alto - 0.16 * azar[i]) / 0.42;
        if (calor > 1) continue;
        if (calor > 0) {
          const vivo = calor > 0.58 ? relamp : oro, k = min(1, calor * 1.55);
          for (let m = 0; m < 3; m++) color[m] = mezcla(color[m], vivo[m], k);
          fuerza = mezcla(fuerza, 1.08, calor * calor);
          if (calor > 0.40) letra = 33 + floor(ruido(i, floor(tiempo * 24)) * 93);
        }
      }
      poner(estatua, i, letra, corona ? QUE.corona : QUE.figura, color, min(1.15, fuerza * viva));
    }
  };
  const QUIETO = 0.002; // radianes: ni una décima de casilla
  /* Casi siempre está quieto. Mientras no gire ni cambie su luz o emoción, vale el de la imagen anterior. */
  const figura = (q, e, tinte, lugar) => {
    const { nube, giro = 0, cabeceo = 0, forja = 1, foco, letras, emocion = 0 } = e, { estatua, postura: p } = q;
    const igual = p?.nube === nube && p.tinte === tinte && p.letras === letras && p.c === lugar.c && p.f === lugar.f && p.alto === lugar.alto && abs(p.giro - giro) < QUIETO && abs(p.cabeceo - cabeceo) < QUIETO && abs((p.emocion ?? 0) - emocion) < 0.015;
    if (!igual || forja < 1 || foco || emocion > 0.02) {
      girar(q, nube, lugar, giro, cabeceo, foco);
      grabar(q, e, tinte, lugar);
      q.postura = forja < 1 || foco || emocion > 0.02 ? null : { ...lugar, nube, tinte, letras, giro, cabeceo, emocion };
    }
    for (let i = 0; i < q.casillas; i++) {
      if (!estatua.letra[i]) continue;
      q.letra[i] = estatua.letra[i];
      q.que[i] = estatua.que[i];
      q.rojo[i] = estatua.rojo[i];
      q.verde[i] = estatua.verde[i];
      q.azul[i] = estatua.azul[i];
    }
  };

  /* Proyecta un punto 3D de la escultura (ojo, boca) a coordenadas de casilla en pantalla. */
  const proyectar = (px, py, pz, e, lugar, forma) => {
    const giro = e.giro ?? 0, cabeceo = e.cabeceo ?? 0, unidad = lugar.alto / ALTURA, hondo = pz * cos(giro) - px * sin(giro);
    return { c: lugar.c + (px * cos(giro) + pz * sin(giro)) * unidad / forma, f: lugar.f - (py * cos(cabeceo) + hondo * sin(cabeceo)) * unidad, unidad };
  };
  /* Dónde cae en pantalla el ojo vivo, el que no se esconde cuando mira hacia los mandos. */
  const sitioDelOjo = (e, lugar, forma) => {
    const { x, y, z, r } = e.nube?.ojo ?? Dioses.zeus.ojo, p = proyectar(x, y, z, e, lugar, forma);
    return { c: p.c, f: p.f, r: r * p.unidad };
  };
  /* Ojo vivo almendrado y hundido en la cuenca, con párpados tallados, anillo limbal, iris radial y rebote de luz en la mejilla. */
  const ojoVivo = (q, e, tinte, { c: ex, f: ey, r: er }) => {
    const { columnas, filas, forma, letra } = q, ojo = { x: 0, y: 0, abierto: 1, fulgor: 0, ...e.ojo }, emo = e.emocion ?? 0;
    if (ojo.abierto < 0.02) return;
    const tGlow = emo > 0.25 ? tinte.critica : ojo.fulgor > 0.4 ? tinte.oro : tinte.iris;
    for (let f = max(0, floor(ey - er * 2.5)); f <= min(filas - 1, ey + er * 2.5); f++) {
      for (let c = max(0, floor(ex - er * 2.7 / forma)); c <= min(columnas - 1, ex + er * 2.7 / forma); c++) {
        const i = f * columnas + c, u = (c + 0.5 - ex) * forma / er, v = (f + 0.5 - ey) / er, r = sqrt(u * u + v * v * 1.9);
        const parpado = 0.50 * sqrt(max(0, 1 - u * u)) ** 1.15 * ojo.abierto;
        if (abs(v) > parpado) {
          if (ojo.abierto > 0.25 && abs(v) < parpado + 0.19 && abs(u) < 1.06) {
            const pend = (v > 0 ? -1 : 1) * u;
            const trazo = abs(u) < 0.36 ? (v < 0 ? 45 : 95) : pend > 0 ? 47 : 92; // _ - / \
            poner(q, i, trazo, QUE.ojo, emo > 0.2 ? tinte.critica : tinte.tormenta, v < 0 ? 0.42 : 0.26);
          } else if (letra[i]) {
            const luz = ojo.abierto * exp(-r * 1.25) * (0.48 + 0.48 * ojo.fulgor + 0.28 * emo) * (0.30 + max(q.rojo[i], q.verde[i], q.azul[i]) / 255);
            alumbrar(q, i, tGlow, luz);
          }
          continue;
        }
        const iu = u - ojo.x * 0.36, iv = v - ojo.y * 0.20, ri = sqrt(iu * iu + iv * iv) / 0.54, pupila = 0.36 - 0.12 * max(ojo.fulgor, emo * 0.6);
        const ang = (round(atan2(iu, -iv) / (PI / 4)) + 8) % 4;
        if (abs(iu + 0.18) < 0.095 && abs(iv + 0.18) < 0.115) {
          poner(q, i, 64, QUE.ojo, tinte.relampago, 1.12);
        } else if (ojo.fulgor > 0.32 && abs(iu - 0.16) < 0.075 && abs(iv - 0.16) < 0.09) {
          poner(q, i, 42, QUE.ojo, tinte.tinta, 0.95);
        } else if (ri < pupila) {
          letra[i] = q.que[i] = 0;
        } else if (ri < 1) {
          const ch = ri > 0.84 ? 35 : ri < 0.56 ? 42 : "|/-\\".charCodeAt(ang); // # exterior, * anillo interno, fibras radiales
          poner(q, i, ch, QUE.ojo, emo > 0.35 && ri > 0.72 ? tinte.critica : tinte.iris, ri > 0.84 ? 0.86 : ri > 0.52 ? 1.04 : 0.78);
          if (ojo.fulgor || emo > 0.1) alumbrar(q, i, tinte.relampago, ojo.fulgor * 0.75 + emo * 0.32);
        } else {
          poner(q, i, conTinta(0.60 - 0.34 * r * r), QUE.ojo, tinte.tinta, 0.82 - 0.38 * r * r);
        }
      }
    }
  };

  /* Labios vivos / articulación ASCII sincronizada con las vocales reales. Hades exhala humo espectral. */
  const bocaViva = (q, e, tinte, lugar) => {
    const habla = e.habla ?? 0;
    if (habla < 0.04) return;
    const { columnas, filas, forma, azar } = q, clave = e.escultura ?? e.nube?.dios ?? "zeus";
    const info = BOCAS[clave] ?? BOCAS.zeus, p = proyectar(info.x, info.y, info.z, e, lugar, forma);
    if (info.espectro) {
      const t = e.tiempo;
      for (let n = 0; n < 11; n++) {
        const vida = resto(t * (0.95 + 0.45 * ruido(n, 3)) + n * 0.17, 1);
        const cx = p.c + (sin(t * 3.4 + n * 1.9) * 0.11 + ((n % 5) - 2) * 0.042) * p.unidad / forma;
        const fy = p.f + (0.08 - vida * 0.56) * p.unidad;
        const col = round(cx), fil = round(fy);
        if (col < 0 || col >= columnas || fil < 0 || fil >= filas) continue;
        const br = sin(vida * PI) * habla * 1.05;
        if (br > 0.14) poner(q, fil * columnas + col, "~().".charCodeAt(n % 4), QUE.ojo, n % 3 === 0 ? tinte.relampago : tinte.iris, min(1.12, br));
      }
      return;
    }
    const vocal = e.vocal ?? 0.55, anchoBoca = e.anchoBoca ?? 1.0;
    const rx = info.rx * p.unidad * (0.88 + 0.24 * anchoBoca), ry = info.ry * p.unidad * (0.22 + 0.72 * habla * (0.45 + 0.55 * vocal));
    const f0 = max(0, floor(p.f - ry - 1.5)), f1 = min(filas - 1, floor(p.f + ry + 1.5));
    const c0 = max(0, floor(p.c - rx / forma - 1.5)), c1 = min(columnas - 1, floor(p.c + rx / forma + 1.5));
    const colLabio = (e.emocion ?? 0) > 0.3 ? tinte.critica : tinte.iris;
    for (let f = f0; f <= f1; f++) {
      for (let c = c0; c <= c1; c++) {
        const u = (c + 0.5 - p.c) * forma / max(0.5, rx), v = (f + 0.5 - p.f) / max(0.45, ry), d = u * u + v * v * 1.15;
        if (d > 1.75) continue;
        const i = f * columnas + c;
        if (d < 0.76) {
          poner(q, i, 32, QUE.figura, colLabio, 0);
        } else if (d < 1.28) {
          const ch = v < -0.18 ? 45 : v > 0.22 ? 95 : 126; // - _ ~
          poner(q, i, ch, QUE.figura, (e.emocion ?? 0) > 0.25 ? tinte.critica : tinte.tinta, 0.52 + 0.32 * habla);
        } else if (azar[i] > 0.55) {
          alumbrar(q, i, colLabio, 0.24 * habla);
        }
      }
    }
  };

  /* Atmósfera ASCII propia de cada dios alrededor del busto (sin tapar el rostro). */
  const efectosDios = (q, e, tinte, lugar) => {
    const { columnas, filas, forma, que } = q, clave = e.escultura ?? e.nube?.dios ?? "zeus", t = e.tiempo, emo = e.emocion ?? 0;
    const rad = lugar.alto * 0.64, total = emo > 0.15 ? 36 : 26;
    const traza = (c, f, ch, color, fuerza) => {
      const col = round(c), fil = round(f);
      if (col < 0 || col >= columnas || fil < 0 || fil >= filas) return;
      const i = fil * columnas + col;
      if (que[i] >= QUE.figura && que[i] !== QUE.lluvia) return; // no tapa la cara ni el ojo
      poner(q, i, ch, QUE.rayo, color, min(1.08, fuerza));
    };
    for (let n = 0; n < total; n++) {
      const s = ruido(n, 71), s2 = ruido(n, 103);
      if (clave === "kratos" || clave === "kratos_joven") {
        const vida = resto(t * (0.28 + 0.26 * s) + s2, 1);
        const lado = (n % 2 ? 1 : -1) * (0.48 + 0.50 * s) + sin(t * 2.2 + n * 1.7) * 0.08;
        const c = lugar.c + lado * rad / forma, f = lugar.f + (0.72 - vida * 1.44) * rad;
        const col = n % 3 === 0 ? tinte.relampago : emo > 0.15 ? tinte.critica : tinte.oro;
        const fr = (1 - vida * 0.85) * (0.62 + 0.45 * s2 + emo * 0.25);
        traza(c, f, vida < 0.35 ? 42 : vida < 0.72 ? 43 : 39, col, fr); // * + '
        if (s > 0.45) traza(c - sin(t * 2 + n) * 0.5, f + 1, 46, tinte.oro, fr * 0.55); // estela
      } else if (clave === "hades") {
        const vida = resto(t * (0.20 + 0.16 * s) + s2, 1);
        const lado = (n % 2 ? 1 : -1) * (0.50 + 0.45 * s) + sin(t * 1.6 + n * 2.1) * 0.12;
        const c = lugar.c + lado * rad / forma, f = lugar.f + (0.62 - vida * 1.38) * rad;
        const fr = sin(vida * PI) * (0.62 + 0.38 * s);
        const ch = "~().".charCodeAt(n % 4);
        traza(c, f, ch, n % 2 ? tinte.iris : tinte.oro, fr);
        if (s > 0.5) traza(c + (n % 2 ? 1 : -1) * 0.6, f + 1, 46, tinte.iris, fr * 0.52);
      } else if (clave === "zeus") {
        const parp = sin(t * 9.5 + n * 3.7) * sin(t * 3.1 + n);
        if (parp < 0.35 && emo < 0.2) continue;
        const ang = -PI * 0.88 + (n / total) * PI * 1.76;
        const c = lugar.c + cos(ang) * rad * (0.72 + 0.24 * s) / forma;
        const f = lugar.f + sin(ang) * rad * (0.74 + 0.14 * s2) - rad * 0.10;
        const col = emo > 0.2 && n % 2 === 0 ? tinte.critica : parp > 0.7 ? tinte.relampago : tinte.iris;
        traza(c, f, "/\\+*".charCodeAt((floor(t * 12) + n) % 4), col, 0.68 + 0.40 * s2);
        if (parp > 0.68) traza(c + (n % 2 ? 1 : -1), f + (n % 3 === 0 ? -1 : 1), 46, tinte.oro, 0.62);
      } else if (clave === "poseidon") {
        const ang = t * 0.25 + n * (2 * PI / total);
        const c = lugar.c + cos(ang) * rad * (0.74 + 0.22 * s) / forma;
        const f = lugar.f + sin(ang * 1.2) * rad * 0.58 + sin(t * 2.1 + n) * 2;
        traza(c, f, "~'*.".charCodeAt(n % 4), n % 2 ? tinte.iris : tinte.oro, 0.52 + 0.44 * (0.5 + 0.5 * sin(t * 3.2 + n * 1.7)));
      } else {
        const ang = t * (clave === "anubis" ? 0.14 : 0.18) + n * (2 * PI / total);
        const c = lugar.c + cos(ang) * rad * (0.74 + 0.24 * s) / forma;
        const f = lugar.f + sin(ang * 0.9) * rad * 0.64;
        const ch = (clave === "odin" ? "*x+'" : clave === "atenea" ? "+*:'" : ".*:'").charCodeAt(n % 4);
        const col = emo > 0.2 && n % 2 === 0 ? tinte.critica : (n % 2 ? tinte.oro : tinte.iris);
        traza(c, f, ch, col, 0.50 + 0.42 * (0.5 + 0.5 * sin(t * 2.5 + n * 2.3)));
      }
    }
  };

  /* El camino de un rayo: una recta que se quiebra por la mitad una y otra vez. Los quiebros pequeños tiemblan; los grandes, no. */
  const quebrar = (x0, y0, x1, y1, semilla, temblor, { quiebro, mece }) => {
    let puntos = [x0, y0, x1, y1];
    for (let nivel = 0; nivel < 5; nivel++) {
      const nuevos = [];
      for (let i = 0; i + 3 < puntos.length; i += 2) {
        const ax = puntos[i], ay = puntos[i + 1], bx = puntos[i + 2], by = puntos[i + 3];
        const lado = (ruido(semilla + nivel * 17, i + (nivel > 1 ? temblor * 31 : 0)) - 0.5) * quiebro[nivel];
        nuevos.push(ax, ay, (ax + bx) / 2 - (by - ay) * lado, (ay + by) / 2 + (bx - ax) * lado);
      }
      nuevos.push(x1, y1);
      puntos = nuevos;
    }
    if (mece) { // y encima ondea, menos en las puntas
      const largo = Math.hypot(x1 - x0, y1 - y0) || 1, nx = (y0 - y1) / largo, ny = (x1 - x0) / largo, n = puntos.length / 2 - 1;
      for (let i = 1; i < n; i++) {
        const k = i / n, aparta = mece[0] * sin(k * PI) * sin(k * mece[1] * 2 * PI + semilla + temblor * 0.55);
        puntos[i * 2] += nx * aparta;
        puntos[i * 2 + 1] += ny * aparta;
      }
    }
    return puntos;
  };
  /* Cómo va una descarga a los `edad` segundos: baja en un suspiro, repite dos o tres veces y se apaga. */
  const DURA = 0.62, DETRAS = 0.45; // y lo que tarda en caer el rayo detrás del arma: con él suena su trueno
  const descarga = (semilla, edad) => {
    const temblor = floor(edad / 0.05);
    return { avance: min(1, edad / 0.07), temblor, fuerza: edad < 0.09 ? 1 : exp((0.09 - edad) / 0.17) * (0.50 + 0.50 * ruido(semilla, temblor)) };
  };
  /* Su luz sobre lo demás. Sube y baja una sola vez: si repitiera con el rayo, la imagen entera parpadearía. */
  const fogonazo = (edad) => (edad < 0.05 ? max(0, edad / 0.05) : exp((0.05 - edad) / 0.16));
  /* `de` y `a`, en columnas y filas. Crece de una punta a la otra según `avance`; `fuerza` va de 0 a 1. */
  const rayo = (q, { de, a, semilla, avance = 1, fuerza = 1, temblor = 0, estilo = Dioses.RAYO, ramas = estilo.ramas, grueso = estilo.grueso }, tinte) => {
    const { columnas, filas, forma, energia, letra, que, azar } = q, ANCHO = 4.2;
    let f0 = filas, f1 = -1;
    const marcar = (x, y, cuanta, fino) => {
      const c = x / forma, ca = max(0, floor(c - ANCHO / forma)), cb = min(columnas - 1, floor(c + ANCHO / forma)), fa = max(0, floor(y - ANCHO)), fb = min(filas - 1, floor(y + ANCHO));
      f0 = min(f0, fa);
      f1 = max(f1, fb);
      for (let f = fa; f <= fb; f++) {
        for (let k = ca; k <= cb; k++) {
          const dx = (k + 0.5) * forma - x, dy = f + 0.5 - y, d = sqrt(dx * dx + dy * dy) / fino, i = f * columnas + k;
          const v = cuanta * (exp(-d * d * 1.1) + 0.36 * exp(-d / 1.35));
          if (v > energia[i]) energia[i] = v;
        }
      }
    };
    const recorrer = (puntos, cuanto, cuanta, fino) => {
      const tramos = puntos.length / 2 - 1, fin = tramos * cuanto;
      for (let i = 0; i < fin; i++) {
        const ax = puntos[i * 2], ay = puntos[i * 2 + 1], dx = puntos[i * 2 + 2] - ax, dy = puntos[i * 2 + 3] - ay, pasos = max(1, floor(sqrt(dx * dx + dy * dy) / 0.55)), parte = min(1, fin - i);
        for (let n = 0; n <= pasos * parte; n++) marcar(ax + dx * n / pasos, ay + dy * n / pasos, cuanta, fino);
      }
    };
    const x0 = de[0] * forma, x1 = a[0] * forma, tronco = quebrar(x0, de[1], x1, a[1], semilla, temblor, estilo), dentro = codigos(estilo.letras);
    recorrer(tronco, avance, fuerza, grueso);
    for (let n = 0; n < ramas; n++) {
      const nudo = 6 + floor(ruido(semilla, 40 + n) * 20), sale = nudo / 32;
      if (avance <= sale) continue;
      const giro = (n % 2 ? 1 : -1) * (0.45 + 0.5 * ruido(semilla, 50 + n)), largo = (0.22 + 0.2 * ruido(semilla, 60 + n)), dx = x1 - x0, dy = a[1] - de[1];
      const bx = tronco[nudo * 2], by = tronco[nudo * 2 + 1];
      recorrer(quebrar(bx, by, bx + (dx * cos(giro) - dy * sin(giro)) * largo, by + (dx * sin(giro) + dy * cos(giro)) * largo, semilla + 9 + n, temblor, estilo), min(1, (avance - sale) * 2.5), fuerza * 0.62, grueso * 0.7);
    }
    for (let i = f0 * columnas; i < (f1 + 1) * columnas; i++) {
      const v = energia[i];
      if (!v) continue;
      energia[i] = 0;
      if (v > 0.55) poner(q, i, dentro[floor(resto(azar[i] * 7 + temblor * 0.37, 1) * dentro.length)], QUE.rayo, v > 0.95 ? tinte.relampago : tinte.oro, min(1, v * 1.4));
      else if (v > 0.24) poner(q, i, conTinta(v * 1.05), QUE.rayo, tinte.oro, min(1, v * 1.7));
      else if (v > 0.03) { // el resplandor tiñe lo que haya cerca
        if (!letra[i]) poner(q, i, v > 0.13 ? 58 : 46, QUE.lluvia, tinte.oro, 0);
        alumbrar(q, i, tinte.oro, v * 2.1);
      }
    }
  };

  /* El nombre, en letras grandes hechas de letras pequeñas. `dibujo` son sus filas, con medios bloques como los de la terminal. */
  const rotulo = (q, { dibujo, c: cx, f: cy, talla, forja = 1, fuerza = 1, corrido = 0 }, tinte, tiempo) => {
    const { columnas, filas, azar } = q, anchura = dibujo[0].length * 2 * talla, c0 = round(cx - anchura / 2), f0 = round(cy - dibujo.length * talla);
    const lleno = (x, y) => { const l = dibujo[y >> 1]?.[x] ?? " "; return l === "█" || l === (y & 1 ? "▄" : "▀"); };
    for (let f = max(0, f0); f < min(filas, f0 + dibujo.length * 2 * talla); f++) {
      const y = floor((f - f0) / talla), salto = corrido && ruido(floor(f / 2), floor(tiempo * 20)) > 0.6 ? round((ruido(f >> 1, 5 + floor(tiempo * 20)) - 0.5) * 16 * corrido) : 0;
      for (let c = max(0, c0 - 2); c < min(columnas, c0 + anchura + 2); c++) {
        const en = (dx) => lleno(floor((c - c0 - salto + dx) / (2 * talla)), y), i = f * columnas + c;
        const calor = 1 - (forja * 1.5 - (c - c0) / anchura - 0.12 * azar[i]) / 0.38;
        if (calor > 1) continue;
        if (en(0)) {
          poner(q, i, calor > 0.4 ? 33 + floor(ruido(i, floor(tiempo * 22)) * 93) : "@#%8W"[floor(azar[i] * 5)].charCodeAt(0), QUE.rotulo, tinte.tinta, fuerza * (1 - max(0, calor)) * (0.80 + 0.20 * azar[i]));
          if (calor > 0) alumbrar(q, i, calor > 0.6 ? tinte.relampago : tinte.oro, fuerza * min(1, calor * 1.6));
        } else if (en(1)) poner(q, i, 47, QUE.rotulo, tinte.iris, fuerza * 0.75);
        else if (en(-1)) poner(q, i, 47, QUE.rotulo, tinte.fantasma, fuerza * 0.75);
      }
    }
  };

  /* Las 3 intros épicas extra (eclipse, forja, grieta) también dibujadas en letras puras. */
  const cinematicaFondo = (q, e, tinte) => {
    const c = e.cinematica;
    if (!c || c.tipo === "tormenta") return;
    const peso = 1 - entre(c.viaje, 0, 1);
    if (peso <= 0.02) return;
    const { columnas, filas, forma, azar } = q, { c: cx, f: cy, radio } = e.lugar, t = c.t;

    if (c.tipo === "eclipse") {
      const rSol = radio * (0.62 + 0.36 * suave(t / 1.4));
      const fuerza = suave(t / 0.65) * peso;
      for (let f = 0; f < filas; f++) {
        for (let k = 0; k < columnas; k++) {
          const dx = (k + 0.5 - cx) * forma, dy = f + 0.5 - cy, dist = sqrt(dx * dx + dy * dy);
          if (dist < rSol * 0.72 || dist > rSol * 2.05) continue;
          const i = f * columnas + k;
          const dAnillo = abs(dist - rSol) / max(1, radio * 0.09);
          const ang = atan2(dy, dx);
          const rayos = max(0, cos((ang - e.tiempo * 0.14) * 6)) ** 10 * entre(1.85 - dist / rSol, 0, 1);
          const haloSol = exp(-dAnillo * dAnillo * 0.85);
          const brillo = max(haloSol, rayos * 0.85) * fuerza;
          if (brillo > 0.10) {
            const letra = brillo > 0.78 ? 64 : brillo > 0.52 ? 35 : brillo > 0.30 ? 42 : 58; // @ # * :
            poner(q, i, letra, QUE.lluvia, brillo > 0.65 ? tinte.relampago : tinte.oro, min(1, brillo * 1.15));
          }
        }
      }
    } else if (c.tipo === "forja") {
      const sube = suave(t / 1.0) * peso;
      const corte = filas * (0.28 + 0.10 * (1 - sube));
      for (let f = floor(max(0, corte)); f < filas; f++) {
        const calor = ((f - corte) / max(1, filas - corte)) ** 1.35 * sube;
        for (let k = 0; k < columnas; k++) {
          const i = f * columnas + k;
          const llama = calor * (0.55 + 0.45 * sin(k * 0.25 + e.tiempo * 6 + azar[i] * 5));
          if (llama > 0.12) {
            const letra = llama > 0.65 ? 35 : llama > 0.40 ? 37 : llama > 0.24 ? 61 : 58; // # % = :
            poner(q, i, letra, QUE.lluvia, llama > 0.55 ? tinte.oro : tinte.brasa, min(1, llama * 1.1));
          }
        }
      }
      // Chispas verticales subiendo desde la fragua.
      for (let n = 0; n < 44; n++) {
        const k = floor(ruido(n, 3) * columnas);
        const vel = 18 + 34 * ruido(n, 7);
        const fBase = filas - 1 - floor(resto(t * vel + ruido(n, 11) * filas * 1.4, filas + 4));
        for (let seg = 0; seg < 3; seg++) {
          const f = fBase + seg;
          if (f < 0 || f >= filas || k < 0 || k >= columnas) continue;
          const i = f * columnas + k;
          const fr = (1 - seg * 0.30) * sube;
          poner(q, i, seg === 0 ? 42 : 124, QUE.rayo, seg === 0 ? tinte.relampago : tinte.oro, fr); // * |
        }
      }
    } else if (c.tipo === "grieta") {
      const abre = suave(t / 0.85) * peso;
      const ancho = max(1, radio * (0.04 + 1.95 * suave((t - 0.55) / 0.85)) * peso / forma);
      const avance = min(1, t / 0.55);
      for (let f = 0; f < filas; f++) {
        if (f > filas * avance && f < filas * (1 - avance)) continue;
        const quiebro = sin(f * 0.37 + floor(e.tiempo * 14) * 0.6) * 1.6 + sin(f * 0.83) * 0.9;
        const centro = cx + quiebro;
        const cIzq = round(centro - ancho * 0.5), cDer = round(centro + ancho * 0.5);
        for (let k = max(0, cIzq - 5); k <= min(columnas - 1, cDer + 5); k++) {
          const i = f * columnas + k;
          const dIzq = abs(k - cIzq), dDer = abs(k - cDer);
          if (k > cIzq && k < cDer) {
            // Fondo interior brillante de la fisura.
            const m = 1 - min(1, abs(k - centro) / max(1, ancho * 0.5));
            if (m > 0.45 && azar[i] > 0.65) poner(q, i, 58, QUE.lluvia, tinte.tormenta, m * 0.32 * abre);
          } else if (dIzq <= 5 || dDer <= 5) {
            const esIzq = dIzq <= dDer;
            const d = esIzq ? dIzq : dDer;
            const fr = exp(-d * 0.55) * abre;
            if (fr > 0.14) {
              const letra = d === 0 ? (esIzq ? 47 : 92) : d === 1 ? 124 : azar[i] > 0.5 ? 61 : 45; // / \ | = -
              poner(q, i, letra, QUE.rayo, d === 0 ? tinte.relampago : esIzq ? tinte.iris : tinte.fantasma, min(1, fr * 1.25));
            }
          }
        }
      }
    }
  };

  const cinematicaFrente = (q, e, tinte) => {
    const c = e.cinematica;
    if (!c || c.tipo === "tormenta") return;
    const peso = 1 - entre(c.viaje, 0, 1);
    if (peso <= 0.02) return;
    const { columnas, filas, forma, azar } = q, { c: cx, f: cy, radio } = e.lugar, t = c.t;

    if (c.tipo === "eclipse") {
      // Destello «anillo de diamante» y flare horizontal.
      const d = (t - c.corona) / 0.55;
      if (d > -0.25 && d < 1.8) {
        const br = exp(-(((d - 0.15) / 0.42) ** 2)) * peso;
        const rSol = radio * (0.62 + 0.36 * suave(t / 1.4));
        const fx = cx + (rSol * 0.72) / forma, fy = cy - rSol * 0.68;
        const fInt = round(fy);
        if (fInt >= 0 && fInt < filas) {
          for (let k = 0; k < columnas; k++) {
            const distH = abs(k - fx) / max(1, columnas * 0.42);
            const fl = exp(-distH * distH * 2.5) * br;
            if (fl > 0.12) poner(q, fInt * columnas + k, fl > 0.65 ? 61 : 45, QUE.rayo, fl > 0.75 ? tinte.relampago : tinte.oro, min(1, fl * 1.3));
          }
        }
        for (let f = max(0, floor(fy - 4)); f <= min(filas - 1, floor(fy + 4)); f++) {
          for (let k = max(0, floor(fx - 7)); k <= min(columnas - 1, floor(fx + 7)); k++) {
            const dx = (k - fx) * forma, dy = f - fy, dist = sqrt(dx * dx + dy * dy);
            const est = exp(-dist * 0.48) * br;
            if (est > 0.18) poner(q, f * columnas + k, est > 0.72 ? 64 : 42, QUE.rayo, est > 0.65 ? tinte.relampago : tinte.oro, min(1, est * 1.4));
          }
        }
      }
    } else if (c.tipo === "forja") {
      // Ondas de choque elípticas de golpe de yunque.
      for (const hit of [0.5, c.corona]) {
        const age = t - hit;
        if (age <= 0 || age >= 0.75) continue;
        const p = age / 0.75, rx = radio * (0.4 + p * 2.5), ry = radio * (0.14 + p * 0.52), op = (1 - p) ** 1.4 * peso;
        for (let k = 0; k < 120; k++) {
          const ang = (k / 120) * PI * 2;
          const col = round(cx + cos(ang) * rx / forma), fil = round(cy + sin(ang) * ry);
          if (col >= 0 && col < columnas && fil >= 0 && fil < filas) {
            poner(q, fil * columnas + col, op > 0.5 ? 61 : 45, QUE.rayo, op > 0.65 ? tinte.relampago : tinte.oro, min(1, op * 1.25));
          }
        }
      }
    } else if (c.tipo === "grieta") {
      // Fragmentos horizontales de ruptura cromática.
      const act = exp(-(((t - 0.85) / 0.58) ** 2)) * peso;
      if (act > 0.08) {
        for (let n = 0; n < 12; n++) {
          const fil = floor(ruido(n, floor(e.tiempo * 14)) * filas);
          const largo = floor(columnas * (0.12 + 0.35 * ruido(n + 12, floor(e.tiempo * 14))));
          const c0 = max(0, floor(cx - largo / 2 + (ruido(n + 30, 5) - 0.5) * columnas * 0.3));
          for (let k = c0; k < min(columnas, c0 + largo); k++) {
            const i = fil * columnas + k;
            if (azar[i] > 0.25) poner(q, i, azar[i] > 0.65 ? 61 : 45, QUE.rayo, n % 2 ? tinte.iris : tinte.fantasma, min(1, act * 0.95));
          }
        }
      }
    }
  };

  /* Una imagen entera. `e`: lugar {c, f, radio}, nube, giro, cabeceo, ojo {x, y, abierto, fulgor}, texto, sectores [{estado, avance}],
     marcas [{lugar, severidad, crece}], rayos, tiempo y, si hacen falta, lluvia, destello, cegado, foco, onda, marea, halo, forja, despejado, orilla y rótulo. */
  const componer = (q, e, tinte) => {
    q.letra.fill(0);
    q.que.fill(0);
    cielo(q, e, tinte);
    cinematicaFondo(q, e, tinte);
    const lugar = { c: e.lugar.c, f: e.lugar.f, alto: e.lugar.radio * 1.62 }, ojo = sitioDelOjo(e, lugar, q.forma);
    if (e.nube && e.forja !== 0) {
      figura(q, e, tinte, lugar);
      ojoVivo(q, e, tinte, ojo);
      bocaViva(q, e, tinte, lugar);
    }
    if (e.cegado) { // con el fogonazo, lo demás se ve más oscuro
      const queda = 1 - 0.55 * e.cegado;
      for (let i = 0; i < q.casillas; i++) { q.rojo[i] *= queda; q.verde[i] *= queda; q.azul[i] *= queda; }
    }
    for (const r of e.rayos ?? []) {
      const vuelta = (r.lugar ?? 0) * 2 * PI, lejos = e.lugar.radio * 1.08;
      rayo(q, { estilo: e.nube?.golpe, ...r, de: r.de ?? [ojo.c, ojo.f], a: r.a ?? [e.lugar.c + sin(vuelta) * lejos / q.forma, e.lugar.f - cos(vuelta) * lejos] }, tinte);
    }
    if (e.nube && e.forja > 0.35 && !e.cinematica) efectosDios(q, e, tinte, lugar);
    cinematicaFrente(q, e, tinte);
    if (e.rotulo) rotulo(q, e.rotulo, tinte, e.tiempo);
    return q;
  };

  // ---- pintura: de las letras a los píxeles ----

  /* La forma de cada letra, ya encajada en su casilla. Así una imagen entera son copias de memoria y no miles de textos. */
  const fundir = (ancho, alto) => {
    const hoja = document.createElement("canvas");
    hoja.width = ancho * ALFABETO.length;
    hoja.height = alto;
    const x = hoja.getContext("2d", { willReadFrequently: true });
    x.font = `700 ${min(alto * 1.06, ancho / 0.56)}px ${getComputedStyle(document.documentElement).getPropertyValue("--codigo")}`;
    x.textAlign = "center";
    x.textBaseline = "middle";
    for (let i = 0; i < ALFABETO.length; i++) {
      x.save();
      x.beginPath();
      x.rect(i * ancho, 0, ancho, alto);
      x.clip();
      x.fillText(ALFABETO[i], (i + 0.5) * ancho, alto * 0.52);
      x.restore();
    }
    const datos = x.getImageData(0, 0, hoja.width, alto).data, tinta = new Uint8Array(hoja.width * alto);
    for (let i = 0; i < tinta.length; i++) tinta[i] = datos[i * 4 + 3];
    return { ancho, alto, linea: hoja.width, tinta };
  };
  /* Los colores salen del tema: aquí no hay ninguno escrito. `leer` da el valor de una de sus variables. */
  const tenir = (leer) => {
    const de = (nombre) => leer(`--${nombre}`).trim().match(/[0-9a-f]{2}/gi).map((n) => parseInt(n, 16)), entrambos = (a, b, k) => a.map((n, i) => mezcla(n, b[i], k));
    const t = Object.fromEntries(["tinta", "oro", "iris", "tormenta", "fantasma", ...GRAVES].map((nombre) => [nombre, de(nombre)]));
    const relampago = entrambos(t.oro, [255, 255, 255], 0.58), sombra = entrambos(t.tormenta, t.tinta, 0.24), brasa = entrambos(t.oro, t.fantasma, 0.28), m = Dioses.MATERIA;
    /* Con qué color responde cada materia a la luz de delante y a la de detrás, si lleva mechones, si es metal/oscura y cuánto brilla. */
    const materias = [];
    materias[m.piedra] = { propia: t.tinta, otra: sombra, viva: 1.02 };
    materias[m.pelo] = { propia: t.tinta, otra: sombra, viva: 1.02, pelo: true };
    materias[m.oro] = { propia: t.oro, otra: brasa, viva: 1.20, corona: true, metal: true };
    materias[m.pintura] = { propia: t.oro, otra: t.oro.map((n) => n * 0.88), viva: 1.32, corona: true };
    materias[m.metal] = { propia: entrambos(t.tinta, t.tormenta, 0.34), otra: t.tormenta, viva: 1.12, metal: true };
    materias[m.crin] = { propia: t.oro, otra: brasa, viva: 1.14, pelo: true, corona: true };
    materias[m.noche] = { propia: entrambos(t.fantasma, t.tinta, 0.34).map((n) => n * 0.78), otra: t.fantasma, viva: 1.06, oscura: true };
    materias[m.marca] = { propia: t.tinta.map((n) => n * 0.36), otra: sombra, viva: 0.72 };
    return { ...t, relampago, sombra, brasa, materias };
  };

  // ---- vida: qué se mueve, y cuánto, en cada imagen ----

  const COLUMNAS = 156, NEGRO = 0xff000000;
  /* La entrada, en segundos: tormenta, un rayo, otro que enciende la corona y forja al dios, el halo, el ojo, el nombre y a su sitio. */
  const ENTRADA = { nubes: 0.18, rayo: 0.5, corona: 0.95, halo: 1.4, nombre: 2.05, lineas: 2.4, viaje: 3.55, entrada: 3.95, llega: 4.25, fin: 4.45 };

  /* Cuánto arrecia la tormenta y cada cuántos segundos truena y relampaguea: uno fijo más otro al azar. */
  const TORMENTAS = { calma: { arrecia: 0.4 }, normal: { arrecia: 1, truena: [20, 25], relampaguea: [7, 9] }, desatada: { arrecia: 1.5, truena: [6, 9], relampaguea: [3.5, 5] } };

  const reposo = (x = 0) => ({ x, v: 0 });
  /* Un muelle sin rebote: llega a su meta sin tirones, aunque la meta cambie a medio camino. */
  const tirar = (m, meta, firmeza, dt) => {
    const lejos = m.x - meta, paso = (m.v + firmeza * lejos) * dt, queda = exp(-firmeza * dt);
    m.v = (m.v - firmeza * paso) * queda;
    m.x = meta + (lejos + paso) * queda;
  };
  const asomar = (x) => (x >= 1 ? 1 : 1 + 2.7 * (max(0, x) - 1) ** 3 + 1.7 * (max(0, x) - 1) ** 2); // se pasa un poco y vuelve

  /* Pone el dibujo en un <canvas> y lo mantiene vivo. `marco` es la caja donde vive el dios: durante la entrada, el <canvas> ocupa
     más. `alCaer` se entera de que ha caído el golpe con el que llega otro. Quien no quiera movimiento lo verá quieto y siempre al día. */
  const montar = (lienzo, marco = lienzo, alCaer = () => {}) => {
    const x = lienzo.getContext("2d", { alpha: false }), sosiego = matchMedia("(prefers-reduced-motion: reduce)");
    const vestir = () => tenir((nombre) => getComputedStyle(document.documentElement).getPropertyValue(nombre)), hechas = new Map(); // las estatuas ya esculpidas
    const giro = reposo(), cabeceo = reposo(), miraX = reposo(), miraY = reposo(), lluvia = reposo(), corriente = reposo(-2);
    const mirada = { x: 0, y: 0, hasta: 0 }, sitio = { c: 0, f: 0, radio: 1 };
    let q = null, tipos = null, imagen = null, pixeles = null, nube = null, obra = null, pedida = "", tinte = vestir(); // con qué se pinta
    let ahora = 0, antes = 0, reloj = 0, turno = 0, coste = 0, calma = 0, estreno = true, rota = true; // el tiempo de aquí se para si la ventana no se ve
    let forja = 0, halo = 0, despierto = 0, marea = 0, golpe = 0, onda = -9, relampago = -9, intro = null, rayos = [];
    let hablaNivel = 0, hablaVocal = 0.5, hablaAncho = 1.0, hablaHasta = 0, hablaActiva = false, hablaDicho = "", hablaCola = "", hablaInicio = 0;
    let emocionModo = "calma", emocionHasta = 0, emocionFuerza = 0;
    let parpadeo = 4, averia = 9, trueno = 20, nubarron = 6; // cuándo toca lo próximo
    let vista = { dios: "zeus", letras: "codigo", aspecto: "ascii", kratos: "joven", cinematica: "tormenta", tormenta: "normal", texto: "eyeofgod ", sectores: [], marcas: [], animo: "calma" };
    let pintor = null;
    const escultura = () => (vista.dios === "kratos" && vista.kratos === "joven" && Dioses.kratos_joven ? "kratos_joven" : vista.dios);

    const medir = () => {
      const densidad = devicePixelRatio || 1, ancho = round(lienzo.clientWidth * densidad), alto = round(lienzo.clientHeight * densidad);
      const suyo = marco.clientWidth * densidad, suAlto = marco.clientHeight * densidad;
      if (!ancho || !alto || !suyo || !suAlto) return false;
      const c = max(4, round(min(suyo, suAlto) / COLUMNAS)), f = round(c * 1.8);
      if (lienzo.width !== ancho || lienzo.height !== alto || !imagen) {
        lienzo.width = ancho;
        lienzo.height = alto;
        imagen = x.createImageData(ancho, alto);
        pixeles = new Uint32Array(imagen.data.buffer);
        rota = true;
      }
      const otra = tipos?.ancho !== c, columnas = floor(ancho / c), filas = floor(alto / f);
      if (otra) tipos = fundir(c, f);
      if (otra || q.columnas !== columnas || q.filas !== filas) [q, rota] = [cuadro(columnas, filas, c / f, otra ? null : q), true];
      estreno ||= otra;
      Object.assign(sitio, { c: suyo / c / 2, f: suAlto / f / 2, radio: min(suyo / f, suAlto / f) * 0.47, columnas: suyo / c, filas: suAlto / f });
      const cual = escultura(), fino = sitio.radio * 1.62 < 45 ? 0.73 : 1, pide = `${cual} ${fino}`; // en una figura pequeña no caben los mechones finos
      if (pide !== pedida) {
        [pedida, obra] = [pide, null];
        if (hechas.has(pide)) llegar(hechas.get(pide));
        else obra = tallar(cual, fino);
      }
      return true;
    };
    /* Ya está esculpido. Si viene a ocupar el sitio de otro, baja con un golpe de los suyos y se forja ahí mismo. */
    const llegar = (nueva) => {
      const releva = nube && nube.dios !== nueva.dios && !intro && !sosiego.matches;
      [nube, obra] = [nueva, null];
      hechas.set(pedida, nueva);
      if (!releva) return;
      [forja, despierto, golpe] = [0, 0, max(golpe, 0.6)];
      rayos.push({ nace: ahora, semilla: 8, de: [sitio.c * 1.5, -6], a: [sitio.c, sitio.f - sitio.radio * 0.62], grueso: 1.4 * nueva.golpe.grueso, ramas: 3, desde: [0.1, 0.9, 0.35] });
      alCaer();
    };
    /* Esculpir lleva cerca de medio segundo. A ratos, para que la tormenta no se pare; más largos si las imágenes van despacio. */
    const esculpirUnRato = (ms) => {
      for (const hasta = performance.now() + ms; obra;) {
        const { done, value } = obra.next();
        if (done) llegar(value);
        else if (performance.now() > hasta) return;
      }
    };

    /* Los colores no saltan: se encienden deprisa y se apagan despacio, como el fósforo de una pantalla vieja. En cero segundos
       no cambia nada; en infinitos, todo. Solo se pintan las casillas que cambian a la vista, y todas si la imagen quedó `rota`. */
    const pintar = (dt) => {
      const { columnas, casillas, letra, rojo, verde, azul, letraVista, rojoVisto, verdeVisto, azulVisto, pintada } = q, { ancho, alto, linea, tinta } = tipos, fila = lienzo.width;
      const sube = 1 - exp(-dt / 0.026), baja = 1 - exp(-dt / 0.09), hacia = (de, a) => de + (a - de) * (a > de ? sube : baja);
      if (rota) {
        pixeles.fill(NEGRO);
        pintada.fill(0);
        rota = false;
      }
      for (let i = 0; i < casillas; i++) {
        const nueva = letra[i];
        if (!nueva && !letraVista[i]) continue;
        let r = rojoVisto[i] = hacia(rojoVisto[i], nueva && min(255, rojo[i])), g = verdeVisto[i] = hacia(verdeVisto[i], nueva && min(255, verde[i])), b = azulVisto[i] = hacia(azulVisto[i], nueva && min(255, azul[i]));
        if (nueva) letraVista[i] = nueva;
        else if (r + g + b < 9) letraVista[i] = rojoVisto[i] = verdeVisto[i] = azulVisto[i] = r = g = b = 0;
        const R = r & 0xfc, G = g & 0xfc, B = b & 0xfc, visto = letraVista[i] && (letraVista[i] << 24 | R << 16 | G << 8 | B) >>> 0; // de 4 en 4: menos no se ve
        if (visto === pintada[i]) continue;
        pintada[i] = visto;
        const forma = ((letraVista[i] || 32) - 32) * ancho, destino = floor(i / columnas) * alto * fila + (i % columnas) * ancho, scan = alto >= 6;
        for (let y = 0; y < alto; y++) {
          const dim = scan && (y & 1) ? 244 : 256;
          for (let c = 0, de = y * linea + forma, a = destino + y * fila; c < ancho; c++, de++, a++) {
            const t = (tinta[de] * dim) >> 8;
            pixeles[a] = t > 6 ? NEGRO | (B * t >> 8) << 16 | (G * t >> 8) << 8 | (R * t >> 8) : NEGRO;
          }
        }
      }
    };
    /* La señal se rompe: franjas corridas, con el cian a un lado y el magenta al otro. */
    const romper = (fuerza) => {
      rota = true;
      const ancho = lienzo.width, alto = lienzo.height, copia = new Uint32Array(ancho), vez = floor(ahora * 20), azar = (n) => ruido(vez * 1.7, n * 3.1);
      for (let n = floor(fuerza * 7); n >= 0; n--) {
        const y0 = floor(azar(n) * alto), y1 = min(alto, y0 + 3 + floor(azar(n + 20) * alto * 0.05 * (0.4 + fuerza)));
        const corrida = round((azar(n + 40) - 0.5) * ancho * 0.14 * fuerza), aparte = 2 + round(fuerza * 5);
        for (let y = y0; y < y1; y++) {
          const fila = y * ancho;
          copia.set(pixeles.subarray(fila, fila + ancho));
          const en = (c) => (c >= 0 && c < ancho ? copia[c] : NEGRO);
          for (let c = 0; c < ancho; c++) {
            const uno = en(c - corrida + aparte), otro = en(c - corrida - aparte);
            pixeles[fila + c] = NEGRO | max(uno & 0xff0000, otro & 0xff0000) | (uno & 0xff00) | (otro & 0xff);
          }
        }
      }
    };

    /* A dónde mira: a lo último que se movió, a la fase en curso o, si no pasa nada, por ahí. */
    const atender = () => {
      if (ahora < mirada.hasta) return;
      const curso = vista.sectores.findIndex((s) => s.estado === "curso");
      if (vista.animo === "trabajo" && curso >= 0) {
        const vuelta = (curso + (vista.sectores[curso].avance || 0.5)) / vista.sectores.length * 2 * PI;
        Object.assign(mirada, { x: sin(vuelta) * 0.8 + (Math.random() - 0.5) * 0.4, y: -cos(vuelta) * 0.7 + (Math.random() - 0.5) * 0.4, hasta: ahora + 0.8 + Math.random() * 1.6 });
      } else if (vista.animo === "fin") Object.assign(mirada, { x: 0, y: 0, hasta: ahora + 3 });
      else Object.assign(mirada, { x: (Math.random() - 0.5) * 1.5, y: (Math.random() - 0.5) * 0.8, hasta: ahora + 2 + Math.random() * 3 });
    };
    /* Un rayo a un punto del halo, y la vista detrás. */
    const tronar = (lugar, mas) => {
      const vuelta = lugar * 2 * PI;
      Object.assign(mirada, { x: sin(vuelta), y: -cos(vuelta), hasta: ahora + 4 });
      rayos.push({ nace: ahora, lugar, semilla: floor(Math.random() * 1000), desde: [sin(vuelta) * 0.8, cos(vuelta) * 0.8, 0.45], ...mas });
    };
    const decir = (cual) => {
      if (intro.dichos.has(cual)) return;
      intro.dichos.add(cual);
      intro.alPaso(cual);
    };
    /* La entrada, un poco más allá. */
    const avanzar = (dt) => {
      const antes = intro.t, llega = (cuando) => antes < cuando && intro.t >= cuando, { columnas, filas } = q;
      const tipoIntro = vista.cinematica ?? "tormenta";
      intro.t += dt * intro.prisa;
      if (intro.t > ENTRADA.corona && antes <= ENTRADA.corona && ((vista.aspecto !== "render" && (obra || !nube)) || intro.espera?.())) intro.t = antes; // no hay a quien coronar, o falta la música: que siga la tormenta
      if (tipoIntro === "tormenta") {
        if (llega(ENTRADA.nubes)) relampago = ahora;
        if (llega(ENTRADA.rayo)) rayos.push({ nace: ahora, semilla: 21, de: [columnas * 0.20, -6], a: [columnas * 0.13, filas * 0.92], grueso: 1.3, ramas: 4, desde: [-0.8, 0.3, 0.4] });
        if (llega(ENTRADA.corona)) rayos.push({ nace: ahora, semilla: 8, de: [columnas * 0.84, -6], a: [intro.lugar.c, intro.lugar.f - intro.lugar.radio * 0.66], grueso: 1.5, ramas: 4, desde: [0.1, 0.9, 0.35] });
      } else if (tipoIntro === "eclipse") {
        if (llega(ENTRADA.rayo)) onda = ahora;
        if (llega(ENTRADA.corona)) [relampago, onda, golpe] = [ahora, ahora, max(golpe, 0.28)];
      } else if (tipoIntro === "forja") {
        if (llega(ENTRADA.rayo)) [golpe, onda] = [max(golpe, 0.35), ahora];
        if (llega(ENTRADA.corona)) {
          [golpe, onda] = [max(golpe, 0.72), ahora];
          rayos.push({ nace: ahora, semilla: 42, de: [columnas * 0.10, filas + 4], a: [intro.lugar.c - intro.lugar.radio * 0.35, intro.lugar.f], grueso: 1.15, ramas: 2, desde: [-0.6, -0.7, 0.4] });
          rayos.push({ nace: ahora, semilla: 43, de: [columnas * 0.90, filas + 4], a: [intro.lugar.c + intro.lugar.radio * 0.35, intro.lugar.f], grueso: 1.15, ramas: 2, desde: [0.6, -0.7, 0.4] });
        }
      } else if (tipoIntro === "grieta") {
        if (llega(ENTRADA.nubes)) golpe = max(golpe, 0.45);
        if (llega(ENTRADA.rayo)) [golpe, onda] = [max(golpe, 0.82), ahora];
        if (llega(ENTRADA.corona)) [golpe, relampago] = [max(golpe, 0.65), ahora];
      }
      if (llega(ENTRADA.llega)) [onda, golpe] = [ahora, max(golpe, 0.3)]; // con el último acorde
      for (const cual of ["nubes", "rayo", "corona", "nombre", "lineas", "viaje", "entrada"]) if (llega(ENTRADA[cual])) decir(cual);
      if (intro.t < ENTRADA.fin) return;
      const { alPaso } = intro;
      intro = null;
      alPaso("fin");
      medir(); // el <canvas> vuelve a su caja, y en esta misma imagen
    };

    /* Todo lo que hay que saber para componer la imagen de ahora. */
    const escena = (dt) => {
      const vivo = !sosiego.matches, trabaja = vista.animo === "trabajo", { clima } = Dioses[vista.dios], { arrecia, truena, relampaguea } = TORMENTAS[vista.tormenta], pose = nube?.pose ?? 0;
      if (!vivo) return { ...vista, escultura: escultura(), clima, giro: pose, nube, lugar: sitio, ojo: { x: 0, y: 0, abierto: vista.animo === "nadie" ? 0.35 : 1 }, tiempo: 0, lluvia: 0.35 * arrecia, orilla: sitio };
      atender();
      tirar(giro, mirada.x * 0.42, 6.5, dt);
      tirar(cabeceo, mirada.y * 0.18, 6.5, dt);
      tirar(miraX, mirada.x, 26, dt);
      tirar(miraY, mirada.y, 26, dt);
      tirar(lluvia, ({ calma: 0.8, trabajo: 0.35, nadie: 0.6 }[vista.animo] ?? 0.25) * arrecia, 2, dt);
      tirar(corriente, trabaja ? 7 : -2, 2, dt); // trabajando, lo que encuentra va hacia él
      marea += corriente.x * dt;

      if ((nube || vista.aspecto === "render") && (intro?.t ?? 9) >= ENTRADA.corona) forja = min(1, forja + dt / 1.05);
      if ((intro?.t ?? 9) >= ENTRADA.halo) halo = min(1, halo + dt / 0.75);
      if (forja > 0.85 && despierto < 1) {
        if (!despierto) [onda, golpe] = [ahora, max(golpe, 0.45)];
        despierto = min(1, despierto + dt / 0.24);
      }
      if (ahora > parpadeo + 0.26) parpadeo = ahora + (Math.random() < 0.2 ? 0.15 : 3 + Math.random() * 4);
      const cierre = ahora - parpadeo, parpado = cierre < 0 ? 1 : cierre < 0.08 ? 1 - suave(cierre / 0.08) : suave((cierre - 0.11) / 0.15);

      if (truena && vista.animo === "calma" && !intro && ahora > trueno) { // sin nada que hacer, truena de vez en cuando
        tronar(Math.random());
        trueno = ahora + truena[0] + Math.random() * truena[1];
      }
      if (relampaguea && !trabaja && !intro && ahora > nubarron) [relampago, nubarron] = [ahora, ahora + relampaguea[0] + Math.random() * relampaguea[1]];
      if (ahora > averia) [golpe, averia] = [max(golpe, 0.2), ahora + 7 + Math.random() * 12];
      golpe *= exp(-dt / 0.13);
      for (const r of rayos) if (r.pesa && ahora >= r.nace) [golpe, onda, r.pesa] = [1, ahora, false];
      rayos = rayos.filter((r) => ahora - r.nace < DURA * (r.dura ?? 1));

      const hablando = hablaActiva || ahora < hablaHasta;
      const VOCAL = { a: [1.0, 0.96], e: [0.58, 1.18], i: [0.36, 1.24], o: [0.86, 0.68], u: [0.46, 0.56] };
      let metaHabla = 0, metaVocal = 0.55, metaAncho = 1.0;
      if (hablando) {
        const idx = hablaCola.length ? floor((ahora - hablaInicio) * 14) % hablaCola.length : -1;
        const ch = idx >= 0 ? hablaCola[idx] : "";
        if (ch in VOCAL) {
          [metaVocal, metaAncho] = VOCAL[ch];
          metaHabla = 0.85 + 0.15 * sin(ahora * 22);
        } else if (ch === " " || ch === "," || ch === ".") {
          metaHabla = ch === " " ? 0.18 : 0.04;
          metaVocal = 0.25;
          metaAncho = 0.95;
        } else if (ch) {
          metaHabla = 0.42;
          metaVocal = 0.35;
          metaAncho = 0.96;
        } else {
          const silaba = max(0, sin(ahora * 15.5) * 0.55 + sin(ahora * 23.0 + 1.2) * 0.30);
          metaHabla = entre(silaba * 1.15, 0, 1);
          metaVocal = 0.5 + 0.5 * sin(ahora * 9.8);
          metaAncho = 0.85 + 0.30 * cos(ahora * 7.5);
        }
      }
      hablaNivel += (metaHabla - hablaNivel) * (1 - exp(-dt * (metaHabla > hablaNivel ? 26 : 16)));
      hablaVocal += (metaVocal - hablaVocal) * (1 - exp(-dt * 18));
      hablaAncho += (metaAncho - hablaAncho) * (1 - exp(-dt * 18));

      const metaEmo = ahora < emocionHasta && emocionModo === "critica" ? 1 : 0;
      emocionFuerza += (metaEmo - emocionFuerza) * (1 - exp(-dt * (metaEmo > emocionFuerza ? 8 : 3)));

      const ultimo = rayos.at(-1), flash = ultimo ? fogonazo(ahora - ultimo.nace) : 0, lejano = 0.4 * fogonazo((ahora - relampago) * 0.6), ola = (ahora - onda) / 0.95;
      const e = {
        nube, escultura: escultura(), clima, letras: vista.letras, tiempo: ahora, marea, halo, forja, texto: vista.texto, lugar: sitio, orilla: sitio, lluvia: lluvia.x,
        giro: pose + giro.x + 0.024 * sin(ahora * 0.55) + (hablando ? 0.03 * sin(ahora * 2.1) : 0),
        cabeceo: cabeceo.x + 0.013 * sin(ahora * 0.83 + 1) + (hablando ? -0.025 * hablaNivel + 0.018 * sin(ahora * 4.2) : 0) + emocionFuerza * 0.05,
        ojo: { x: miraX.x, y: miraY.x, abierto: parpado * suave(despierto) * (vista.animo === "nadie" ? 0.35 : 1), fulgor: max(flash, emocionFuerza * 0.55) },
        habla: hablaNivel, vocal: hablaVocal, anchoBoca: hablaAncho, emocion: emocionFuerza,
        sectores: vista.sectores, marcas: vista.marcas, rayos: rayos.map((r) => ({ ...r, ...descarga(r.semilla, (ahora - r.nace) / (r.dura ?? 1)) })),
        cegado: flash, destello: max((intro ? 1 : 0.55) * flash, (intro ? 2 : 1) * lejano), foco: flash > 0.01 ? { desde: ultimo.desde, fuerza: 0.5 * flash } : null,
        onda: ola < 1 ? { r: 0.15 + 2.5 * (1 - (1 - ola) ** 2), fuerza: 1 - ola } : null,
      };
      for (const s of vista.sectores) s.avance += (s.meta - s.avance) * (1 - exp(-dt * 3));
      let crecen = false;
      for (const m of vista.marcas) if (m.crece !== 1) [m.crece, crecen] = [asomar((ahora - m.nace) / 0.4), true];

      if (intro) {
        const viaje = suave(1 - (1 - entre((intro.t - ENTRADA.viaje) / (ENTRADA.fin - ENTRADA.viaje), 0, 1)) ** 2), { columnas, filas } = q, talla = max(1, floor(columnas * 0.62 / (intro.nombre[0].length * 2)));
        intro.lugar = { c: columnas / 2, f: filas * 0.40, radio: min(columnas * q.forma * 0.47, filas * 0.38) };
        e.lugar = { c: mezcla(intro.lugar.c, sitio.c, viaje), f: mezcla(intro.lugar.f, sitio.f, viaje), radio: mezcla(intro.lugar.radio, sitio.radio, viaje) };
        e.despejado = 1 - viaje;
        const tipoIntro = vista.cinematica ?? "tormenta";
        const factorLluvia = tipoIntro === "tormenta" ? 1 : tipoIntro === "forja" ? 0.55 : 0.30;
        e.lluvia = max(1.2 * factorLluvia * min(1.25, 0.4 + 0.6 * arrecia) * suave(intro.t / 0.5) * e.despejado, e.lluvia * viaje);
        const forjado = (intro.t - ENTRADA.nombre) / 0.75, queda = 1 - viaje * 2.6;
        if (forjado > 0 && queda > 0) e.rotulo = { dibujo: intro.nombre, c: columnas / 2, f: filas * 0.83, talla, forja: min(1, forjado), fuerza: queda, corrido: max(golpe, viaje * 1.5) };
        e.cinematica = { tipo: tipoIntro, t: intro.t, viaje, fin: ENTRADA.fin, corona: ENTRADA.corona };
      }
      const deprisa = intro || hablando || hablaNivel > 0.02 || emocionFuerza > 0.02 || forja < 1 || halo < 1 || rayos.length || golpe > 0.03 || ola < 1 || crecen || cierre > -0.05 || abs(giro.v) + abs(cabeceo.v) > 0.01 || abs(miraX.v) + abs(miraY.v) > 0.05;
      calma = deprisa ? 0 : calma + dt;
      return e;
    };

    const dibujar = (dt) => {
      const empieza = performance.now();
      if (!lienzo.isConnected || !medir()) return false;
      ahora += dt;
      esculpirUnRato(sosiego.matches ? 1e9 : max(nube ? 13 : 8, dt * 500)); // a mitad de uso se espera menos
      if (intro && dt) {
        intro.lugar ??= { c: q.columnas / 2, f: q.filas * 0.40, radio: q.filas * 0.38 };
        avanzar(dt);
      }
      const e = escena(dt);
      if (vista.aspecto === "render" && typeof Render !== "undefined") {
        pintor ??= Render.crear();
        pintor.pintar(lienzo, x, e, tinte, tipos.ancho, tipos.alto, sosiego.matches, golpe);
        estreno = false;
      } else {
        componer(q, e, tinte);
        pintar(estreno || sosiego.matches ? Infinity : dt);
        estreno = false;
        if (!sosiego.matches && golpe > 0.04) romper(golpe);
        x.putImageData(imagen, 0, 0);
      }
      turno++;
      coste += (performance.now() - empieza - coste) * 0.1;
      return true;
    };
    /* Al paso de la pantalla mientras algo se mueva de verdad. En calma, a la mitad: no se nota y gasta menos. */
    const latido = (momento = performance.now()) => {
      reloj = 0;
      const pasa = momento - antes;
      if (!sosiego.matches && pasa < (calma < 0.6 && coste < 13 ? 0 : document.hasFocus() ? 30 : 46)) return seguir();
      antes = momento;
      if (dibujar(entre(pasa / 1000, 0.001, 0.1)) && !sosiego.matches) seguir();
    };
    let dormido = false;
    const seguir = () => {
      if (!reloj && !document.hidden && !dormido) reloj = requestAnimationFrame(latido);
    };
    document.addEventListener("visibilitychange", seguir);
    const tamano = new ResizeObserver(() => { // y en la misma imagen: así nunca se ve estirado
      if (turno && !sosiego.matches && round(lienzo.clientWidth * (devicePixelRatio || 1)) !== lienzo.width) dibujar(0);
      seguir();
    });
    tamano.observe(lienzo);
    tamano.observe(marco);

    return {
      /* Un punto de la ventana que merece atención. */
      mirar(px, py) {
        const caja = marco.getBoundingClientRect(), lejos = max(320, min(innerWidth, innerHeight) * 0.6);
        Object.assign(mirada, { x: entre((px - caja.x - caja.width / 2) / lejos, -1, 1), y: entre((py - caja.y - caja.height / 2) / lejos, -1, 1), hasta: ahora + 4 });
        calma = 0;
      },
      /* Pausa o reanuda la animación (p.ej., al tapar la escena con el informe). */
      dormir(si) {
        dormido = Boolean(si);
        if (dormido && reloj) {
          if (typeof cancelAnimationFrame === "function") cancelAnimationFrame(reloj);
          reloj = 0;
        } else if (!dormido) {
          antes = performance.now();
          seguir();
        }
      },
      /* Quién mira y cómo (`dios`, `letras`, `tormenta`; `colores`, si ha cambiado el tema) y lo que cuenta el halo: `sectores` con su
         avance de 0 a 1 y `marcas` con su severidad. Lo que ya se veía no empieza de nuevo. */
      poner(cambios) {
        const { sectores, marcas, dios, colores, letras, aspecto, kratos, tormenta } = vista;
        vista = { ...vista, ...cambios };
        if (vista.colores !== colores) tinte = vestir();
        if (vista.dios !== dios || vista.letras !== letras || vista.aspecto !== aspecto || vista.kratos !== kratos) {
          golpe = max(golpe, 0.35); // que se note al momento
          rota = true;
        }
        if (vista.tormenta !== tormenta) [trueno, nubarron] = [ahora + 4, ahora + 1.5];
        if (cambios.sectores) vista.sectores = cambios.sectores.map(({ estado, avance = 0 }, i) => ({ estado, meta: avance, avance: sosiego.matches ? avance : sectores[i]?.estado === estado ? sectores[i].avance : 0 }));
        if (cambios.marcas) vista.marcas = cambios.marcas.map((m, i) => (marcas[i]?.lugar === m.lugar && marcas[i].severidad === m.severidad ? marcas[i] : { ...m, nace: ahora, crece: sosiego.matches ? 1 : 0 }));
        seguir();
      },
      /* La señal se rompe. Si ha sido por algo de un punto del halo, además cae allí un rayo; si no, sale una onda. */
      sobresalto(fuerza = 1, lugar) {
        golpe = max(golpe, fuerza);
        if (lugar !== undefined) tronar(lugar);
        else if (fuerza >= 1) onda = ahora;
        seguir();
      },
      /* Un fallo crítico: el arma de ese dios cruza la imagen y, detrás, cae un rayo de los gordos donde ha aparecido. Solo ilumina el
         rayo: con un fogonazo por trazo, la ventana parpadearía. */
      castigar(lugar) {
        const { arma, grueso, ramas } = nube?.golpe ?? {}, en = (x, y) => [sitio.c + x * sitio.radio / q.forma, sitio.f + y * sitio.radio];
        if (!arma || sosiego.matches || rayos.some((r) => r.arma)) return;
        arma.forEach(([espera, x0, y0, x1, y1], i) => rayos.push({ arma, nace: ahora + espera, semilla: 60 + i, de: en(x0, y0), a: en(x1, y1), grueso: 1.25 * grueso, ramas: 0, dura: 2 }));
        tronar(lugar, { nace: ahora + DETRAS, grueso: min(2.1, 1.8 * grueso), ramas: ramas + 2, dura: 1.6, pesa: true });
        golpe = 1;
        seguir();
      },
      /* La entrada. `nombre` son las filas del rótulo; `alPaso` se entera de cuándo toca cada cosa: nubes, rayo, corona, nombre, lineas,
         viaje, entrada y fin; y no lo corona mientras `espera` diga que falta algo. */
      presentar({ nombre, alPaso, espera }) {
        if (sosiego.matches) {
          alPaso("entrada");
          alPaso("fin");
          return;
        }
        dormido = false;
        intro = { t: 0, prisa: 1, nombre, alPaso, espera, dichos: new Set() };
        [forja, halo, despierto, golpe, onda, rayos] = [0, 0, 0, 0, -9, []]; // todo empieza de cero, aunque ya se hubiera visto
        seguir();
      },
      /* Quien tenga prisa no espera. Dice si había algo que cortar. */
      saltar() {
        if (!intro || intro.t >= ENTRADA.viaje) return false;
        Object.assign(intro, { t: ENTRADA.viaje, prisa: 1.6 });
        rayos = [];
        decir("entrada");
        return true;
      },
      /* Activa la animación 3D de habla con lip-sync de vocales reales (streaming o inmediata). */
      hablar(activo, dicho = "") {
        hablaActiva = Boolean(activo);
        if (dicho && dicho !== hablaDicho) {
          const nuevo = dicho.slice(hablaDicho.length) || dicho;
          hablaDicho = dicho;
          hablaCola = nuevo.toLowerCase().normalize("NFD").replace(/\p{M}/gu, "").replace(/[^aeiou ,.a-z]/g, " ");
          hablaInicio = ahora;
          hablaHasta = ahora + entre(hablaCola.length * 0.065, 1.5, 5.5);
          Object.assign(mirada, { x: 0, y: 0.06, hasta: max(mirada.hasta, hablaHasta) });
        } else if (!activo && !dicho) {
          hablaHasta = 0;
          hablaDicho = "";
          hablaCola = "";
        }
        calma = 0;
        seguir();
      },
      /* Expresión temporal según severidad («critica» o «calma»). */
      emocion(modo = "calma", segundos = 5) {
        emocionModo = modo;
        emocionHasta = modo === "critica" ? ahora + segundos : 0;
        calma = 0;
        seguir();
      },
      get fotogramas() { return turno; },
    };
  };

  return { QUE, ALFABETO, ruido, esculpir, tenir, cuadro, componer, descarga, montar };
})();
