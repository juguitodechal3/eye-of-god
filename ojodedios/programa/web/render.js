"use strict";
/* Renderizado en 3D (WebGL) de los dioses: profundidad volumétrica, mirada real,
   parpadeo anatómico, articulación de boca/habla, iluminación normal-mapped, clima,
   halo, rayos de plasma y las 4 intros épicas. 100 % local y sin bibliotecas externas. */
const Render = (() => {
  const { sqrt, abs, min, max, floor, round, sin, cos, exp, PI } = Math;
  const HALO = 0.85;
  const GRAVES = ["baja", "media", "alta", "critica"];
  const entre = (x, a, b) => min(b, max(a, x));
  const suave = (x) => { x = entre(x, 0, 1); return x * x * (3 - 2 * x); };
  const mezcla = (a, b, k) => a + (b - a) * k;
  const resto = (x, n) => x - floor(x / n) * n;
  const ruido = (a, b = 0) => {
    const n = sin(a * 127.1 + b * 311.7) * 43758.5453;
    return n - floor(n);
  };
  const rgba = (c, a = 1) => `rgba(${entre(round(c[0]), 0, 255)}, ${entre(round(c[1]), 0, 255)}, ${entre(round(c[2]), 0, 255)}, ${entre(a, 0, 1).toFixed(3)})`;
  const mezclar = (a, b, k) => [mezcla(a[0], b[0], k), mezcla(a[1], b[1], k), mezcla(a[2], b[2], k)];

  /* Calibración anatómica medida píxel a píxel sobre los 8 bustos:
     ojo/ojo2: [cx, cy, rx, ry, inclinación], boca: [cx, cy, semiAncho], head/nose/shoulders: volumen 3D. */
  const MODELOS = {
    zeus: {
      ojo: [0.426, 0.382, 0.029, 0.0125, 0.00],
      ojo2: [0.576, 0.382, 0.028, 0.0120, 0.00],
      boca: [0.498, 0.543, 0.043], jaw: 0.14, dientes: 0.0, espectro: 0.0, neckY: 0.72,
      head: [0.50, 0.44, 0.25, 0.34], nose: [0.50, 0.45, 0.055, 0.095, 0.24],
      shoulders: [0.50, 0.86, 0.44, 0.22], escala: 1.64, dy: -0.02,
    },
    kratos_joven: {
      ojo: [0.422, 0.312, 0.026, 0.0090, 0.00],
      ojo2: [0.578, 0.312, 0.026, 0.0090, 0.00],
      boca: [0.498, 0.470, 0.056], jaw: 0.10, dientes: 0.42, espectro: 0.0, neckY: 0.59,
      head: [0.50, 0.35, 0.21, 0.28], nose: [0.50, 0.37, 0.048, 0.088, 0.25],
      shoulders: [0.50, 0.80, 0.48, 0.28], escala: 1.62, dy: 0.00,
    },
    kratos: {
      ojo: [0.418, 0.344, 0.028, 0.0090, 0.02],
      ojo2: [0.583, 0.344, 0.027, 0.0090, -0.02],
      boca: [0.501, 0.526, 0.038], jaw: 0.15, dientes: 0.0, espectro: 0.0, neckY: 0.70,
      head: [0.50, 0.42, 0.23, 0.34], nose: [0.50, 0.41, 0.052, 0.092, 0.25],
      shoulders: [0.50, 0.84, 0.50, 0.26], escala: 1.64, dy: 0.02,
    },
    poseidon: {
      ojo: [0.440, 0.374, 0.024, 0.0105, -0.04],
      ojo2: [0.562, 0.371, 0.024, 0.0100, 0.04],
      boca: [0.501, 0.517, 0.031], jaw: 0.13, dientes: 0.0, espectro: 0.0, neckY: 0.69,
      head: [0.50, 0.44, 0.22, 0.32], nose: [0.50, 0.43, 0.048, 0.082, 0.22],
      shoulders: [0.50, 0.80, 0.46, 0.24], escala: 1.68, dy: 0.02,
    },
    hades: {
      ojo: [0.478, 0.462, 0.022, 0.0120, 0.00],
      ojo2: null,
      boca: [0.500, 0.575, 0.042], jaw: 0.00, dientes: 0.0, espectro: 1.0, neckY: 0.74,
      head: [0.51, 0.49, 0.21, 0.30], nose: [0.55, 0.49, 0.038, 0.105, 0.26],
      shoulders: [0.50, 0.86, 0.34, 0.20], escala: 1.68, dy: -0.01,
    },
    atenea: {
      ojo: [0.444, 0.479, 0.029, 0.0125, -0.04],
      ojo2: [0.556, 0.478, 0.028, 0.0120, 0.04],
      boca: [0.496, 0.591, 0.031], jaw: 0.08, dientes: 0.0, espectro: 0.0, neckY: 0.68,
      head: [0.49, 0.50, 0.17, 0.24], nose: [0.495, 0.525, 0.035, 0.072, 0.22],
      shoulders: [0.50, 0.86, 0.38, 0.22], escala: 1.66, dy: 0.00,
    },
    odin: {
      ojo: [0.431, 0.322, 0.026, 0.0105, -0.05],
      ojo2: null,
      boca: [0.501, 0.469, 0.038], jaw: 0.14, dientes: 0.0, espectro: 0.0, neckY: 0.69,
      head: [0.50, 0.40, 0.22, 0.33], nose: [0.50, 0.39, 0.050, 0.088, 0.25],
      shoulders: [0.50, 0.82, 0.46, 0.26], escala: 1.66, dy: 0.01,
    },
    anubis: {
      ojo: [0.422, 0.405, 0.028, 0.0170, 0.10],
      ojo2: [0.579, 0.405, 0.028, 0.0170, -0.10],
      boca: [0.500, 0.566, 0.042], jaw: 0.07, dientes: 0.0, espectro: 0.0, neckY: 0.66,
      head: [0.50, 0.45, 0.19, 0.27], nose: [0.50, 0.515, 0.072, 0.095, 0.40],
      shoulders: [0.50, 0.84, 0.42, 0.24], escala: 1.66, dy: 0.00,
    },
  };

  const SEMILLAS = Array.from({ length: 180 }, (_, i) => ({
    a: ruido(i, 3), b: ruido(i, 7), c: ruido(i, 11), d: ruido(i, 17), e: ruido(i, 23),
  }));

  // ---- caché local de retratos y mapas de profundidad anatómica ----

  const fuentes = new Map();
  const imagenes = new Map();

  const registrarImagenes = (mapa) => {
    for (const [clave, url] of Object.entries(mapa ?? {})) {
      fuentes.set(clave, url);
      imagenes.delete(clave);
    }
  };

  const generarProfundidad = (img, cfg) => {
    const N = 128;
    const c = document.createElement("canvas");
    c.width = c.height = N;
    const cx = c.getContext("2d", { willReadFrequently: true });
    cx.drawImage(img, 0, 0, N, N);
    const px = cx.getImageData(0, 0, N, N).data;
    const mapa = new Uint8Array(N * N);
    const [hx, hy, hrx, hry] = cfg.head;
    const [nx, ny, nrx, nry, nAmp] = cfg.nose;
    const [sx, sy, srx, sry] = cfg.shoulders;
    const [ox, oy, orx, ory] = cfg.ojo;
    const o2 = cfg.ojo2;

    for (let y = 0; y < N; y++) {
      const v = (y + 0.5) / N;
      for (let x = 0; x < N; x++) {
        const u = (x + 0.5) / N;
        const i = (y * N + x) * 4;
        const a = px[i + 3] / 255;
        if (a < 0.04) {
          mapa[y * N + x] = 0;
          continue;
        }
        const lum = (px[i] * 0.299 + px[i + 1] * 0.587 + px[i + 2] * 0.114) / 255;

        // Cráneo/rostro volumétrico con caída suave (sin pliegues en las sienes al girar).
        const dhx = (u - hx) / (hrx * 1.12), dhy = (v - hy) / (hry * 1.08);
        const dHead = dhx * dhx + dhy * dhy;
        let z = 0.50 * exp(-dHead * 1.35);

        // Hombros/pecho en plano posterior con transición continua.
        const dsx = (u - sx) / (srx * 1.15), dsy = (v - sy) / (sry * 1.15);
        const dSh = dsx * dsx + dsy * dsy;
        z = max(z, 0.28 * exp(-dSh * 1.25));

        // Relieve base en alas/orejas/tridente/cuervos/penacho.
        z = max(z, 0.14 * suave((a - 0.15) / 0.7));

        // Puente y punta de nariz (hocico sobresaliente en Anubis).
        const dnx = (u - nx) / nrx, dny = (v - ny) / nry;
        const rN = dnx * dnx + dny * dny;
        if (rN < 3.0) z += nAmp * exp(-rN * 1.35);

        // Arco superciliar sutil.
        const browY = oy - ory * 1.65;
        const b1 = exp(-(((u - 0.50) / (hrx * 0.62)) ** 2) - (((v - browY) / (ory * 1.8)) ** 2));
        z += 0.055 * b1;

        // Cuencas oculares hundidas suavemente para que el ojo viva dentro del cráneo.
        const s1 = exp(-(((u - ox) / (orx * 1.25)) ** 2) - (((v - oy) / (ory * 1.45)) ** 2));
        z -= 0.065 * s1;
        if (o2) {
          const s2 = exp(-(((u - o2[0]) / (o2[2] * 1.25)) ** 2) - (((v - o2[1]) / (o2[3] * 1.45)) ** 2));
          z -= 0.065 * s2;
        }

        // Micro-relieve de rizos, bronce, grabados y laurel a partir de la luminancia.
        z += (lum - 0.42) * 0.065 * a;
        z *= suave(a * 1.35);
        mapa[y * N + x] = entre(round(z * 255), 0, 255);
      }
    }
    return { ancho: N, alto: N, datos: mapa };
  };

  const obtenerImagen = (clave, alCargar) => {
    const id = clave in MODELOS ? clave : "zeus";
    let entrada = imagenes.get(id);
    if (!entrada) {
      const img = new Image();
      img.decoding = "async";
      entrada = { img, listo: false, prof: null, espera: [] };
      imagenes.set(id, entrada);
      img.addEventListener("load", () => {
        entrada.listo = true;
        try {
          entrada.prof = generarProfundidad(img, MODELOS[id]);
        } catch {
          entrada.prof = null;
        }
        const pendientes = entrada.espera.splice(0);
        for (const fn of pendientes) fn(entrada);
      });
      img.addEventListener("error", () => {
        entrada.espera.length = 0;
      });
      img.src = fuentes.get(id) ?? `/modelos/${id}.webp`;
    }
    if (entrada.listo) return entrada;
    if (alCargar) entrada.espera.push(alCargar);
    return null;
  };

  // ---- motor 3D WebGL 1.0 puro (zero dependencias, compatible con WebKitGTK 6 y Chromium) ----

  const VS_3D = `
    precision mediump float;
    attribute vec2 aUv;
    uniform sampler2D uProf;
    uniform float uGiro;
    uniform float uCabeceo;
    uniform float uRespira;
    uniform float uHabla;
    uniform float uVocal;
    uniform vec3 uBoca;
    uniform float uJaw;
    uniform float uNeckY;
    uniform float uEspectro;
    varying vec2 vUv;
    varying float vZ;
    varying float vJaw;
    void main() {
      vUv = aUv;
      float prof = texture2D(uProf, aUv).r;
      // Coordenadas del busto: X derecha, Y arriba, Z hacia la cámara.
      vec3 p = vec3((aUv.x - 0.5) * 2.0, (0.5 - aUv.y) * 2.0, (prof - 0.16) * 0.44);

      // Articulación real 3D de la mandíbula/barba al hablar (bloque natural y ancho).
      float jawMask = 0.0;
      if (uEspectro < 0.5 && uHabla > 0.001) {
        float dx = (aUv.x - uBoca.x) / max(0.045, uBoca.z * 2.95);
        float dy = aUv.y - uBoca.y;
        float horiz = exp(-dx * dx * 1.45);
        float baja = smoothstep(-0.005, 0.025, dy) * (1.0 - smoothstep(uJaw * 0.78, uJaw * 1.65, dy));
        jawMask = horiz * baja * uHabla;
        p.y -= jawMask * (0.015 + 0.008 * uVocal);
        p.z -= jawMask * 0.008;
      }
      vJaw = jawMask;

      // Los hombros giran menos que la cabeza para que el cuello no parezca una lámina rígida.
      float w = mix(0.24, 1.0, smoothstep(uNeckY + 0.16, uNeckY - 0.08, aUv.y));
      float yaw = uGiro * w;
      float pitch = uCabeceo * w;
      float roll = -uGiro * 0.105 * w;

      float cy = cos(yaw), sy = sin(yaw);
      float cp = cos(pitch), sp = sin(pitch);
      float cr = cos(roll), sr = sin(roll);

      // Rotación yaw (eje Y), pitch (eje X) y roll sutil (eje Z).
      vec3 r1 = vec3(p.x * cy + p.z * sy, p.y, -p.x * sy + p.z * cy);
      vec3 r2 = vec3(r1.x, r1.y * cp - r1.z * sp, r1.y * sp + r1.z * cp);
      vec3 r3 = vec3(r2.x * cr - r2.y * sr, r2.x * sr + r2.y * cr, r2.z);

      r3.y += uRespira;
      float dist = 3.1;
      float persp = dist / max(1.0, dist - r3.z * 0.92);
      gl_Position = vec4(r3.xy * persp * 0.88, -r3.z * 0.35, 1.0);
      vZ = prof;
    }
  `;

  const FS_3D = `
    precision mediump float;
    uniform sampler2D uTex;
    uniform sampler2D uProf;
    uniform vec4 uOjo1;     // cx, cy, rx, ry
    uniform float uTilt1;
    uniform vec4 uOjo2;     // cx, cy, rx, ry (rx=0 si no existe)
    uniform float uTilt2;
    uniform vec3 uBoca;     // cx, cy, mw
    uniform float uDientes;
    uniform float uEspectro;
    uniform vec2 uMirada;   // -1..1
    uniform float uAbierto; // 0..1
    uniform float uFulgor;  // 0..1
    uniform float uHabla;   // 0..1
    uniform float uVocal;   // 0..1
    uniform float uAnchoBoca; // 0.5..1.3 según vocal (o/u estrecha, e/i ancha)
    uniform float uEmocion; // 0=calma, 1=furia/crítica
    uniform float uTiempo;
    uniform float uForja;   // 0..1
    uniform float uGiro;
    uniform float uCabeceo;
    uniform vec3 uFocoDir;
    uniform float uFocoFuerza;
    uniform vec3 uIris;
    uniform vec3 uOro;
    uniform vec3 uRelampago;
    varying vec2 vUv;
    varying float vZ;
    varying float vJaw;

    float hash(vec2 p) {
      return fract(sin(dot(p, vec2(127.1, 311.7))) * 43758.5453123);
    }
    float vnoise(vec2 p) {
      vec2 i = floor(p);
      vec2 f = fract(p);
      f = f * f * (3.0 - 2.0 * f);
      return mix(
        mix(hash(i), hash(i + vec2(1.0, 0.0)), f.x),
        mix(hash(i + vec2(0.0, 1.0)), hash(i + vec2(1.0, 1.0)), f.x),
        f.y
      );
    }

    // Evalúa un ojo almendrado calibrado: devuelve (mascaraOjo, parpado, uNorm, vNorm).
    vec4 evalOjo(vec2 uv, vec4 ojo, float tilt, float abierto, out vec2 gShift, out float distLimb) {
      vec2 d = uv - ojo.xy;
      float ct = cos(-tilt), st = sin(-tilt);
      vec2 q = vec2(d.x * ct - d.y * st, d.x * st + d.y * ct);
      float u = q.x / max(0.004, ojo.z);
      float v = q.y / max(0.003, ojo.w);
      float uu = clamp(abs(u), 0.0, 1.0);
      // Curva almendrada anatómica con lagrimales afilados.
      float env = sqrt(max(0.0, 1.0 - uu * uu)) * (1.0 - 0.14 * uu);
      float rawR = abs(v) / max(0.04, env);
      float mask = smoothstep(1.05, 0.86, rawR) * smoothstep(1.04, 0.84, abs(u));

      // Cierre real de párpados: superior baja (72 %), inferior sube (28 %).
      float cierre = 1.0 - clamp(abierto, 0.0, 1.0);
      float yTop = mix(-env, env * 0.24, cierre);
      float yBot = mix(env, env * 0.24, cierre * 0.62);
      float lidTop = smoothstep(yTop + 0.18, yTop - 0.08, v);
      float lidBot = smoothstep(yBot - 0.18, yBot + 0.08, v);
      float lid = clamp(max(lidTop, lidBot), 0.0, 1.0) * mask;

      // Desplazamiento UV suave dentro de la cuenca para seguir la mirada sin deformar comisuras.
      float centerW = smoothstep(1.02, 0.24, length(vec2(u, v * 0.85)));
      vec2 dirLocal = vec2(uMirada.x * ct - uMirada.y * st, uMirada.x * st + uMirada.y * ct);
      vec2 shiftLocal = -dirLocal * vec2(ojo.z * 0.36, ojo.w * 0.26) * centerW;
      gShift = vec2(shiftLocal.x * ct + shiftLocal.y * st, -shiftLocal.x * st + shiftLocal.y * ct);
      distLimb = length(vec2(u - uMirada.x * 0.28, v - uMirada.y * 0.20));
      return vec4(mask, lid, u, v);
    }

    void main() {
      vec2 uv = vUv;
      float alphaBase = texture2D(uTex, uv).a;

      // 1. Deformación y apertura limpia de boca al hablar (salvo Hades espectral).
      float mouthCav = 0.0;
      float teethMask = 0.0;
      float lipShade = 0.0;
      float espectral = 0.0;
      if (uEspectro < 0.5 && uHabla > 0.002) {
        float du = (uv.x - uBoca.x) / max(0.015, uBoca.z * 1.02 * clamp(uAnchoBoca, 0.55, 1.32));
        if (abs(du) < 1.25) {
          float oval = sqrt(max(0.0, 1.0 - min(1.0, du * du)));
          float curve = pow(oval, 0.78);
          float openH = uHabla * (0.0085 + 0.0055 * uVocal) * curve;
          float dy = uv.y - uBoca.y;
          float topEdge = -openH * 0.30;
          float botEdge = openH * 0.74;
          if (dy > topEdge && dy < botEdge && openH > 0.0008) {
            float tY = (dy - topEdge) / max(0.0004, botEdge - topEdge);
            mouthCav = smoothstep(0.0, 0.22, tY) * smoothstep(1.0, 0.78, tY) * smoothstep(1.0, 0.72, abs(du));
            if (uDientes > 0.01) {
              float dBand = smoothstep(0.08, 0.22, tY) * smoothstep(0.50, 0.34, tY) * smoothstep(0.84, 0.28, abs(du));
              teethMask = dBand * uDientes * smoothstep(0.003, 0.008, openH);
            }
          } else if (dy >= botEdge && dy < 0.075) {
            float fall = 1.0 - smoothstep(botEdge, 0.075, dy);
            uv.y -= botEdge * fall * 0.85;
            lipShade = smoothstep(botEdge + 0.007, botEdge, dy) * curve * 0.26;
          } else if (dy <= topEdge && dy > -0.036) {
            float fall = 1.0 - smoothstep(topEdge, -0.036, dy);
            uv.y -= topEdge * fall * 0.72;
            lipShade = smoothstep(topEdge - 0.006, topEdge, dy) * curve * 0.22;
          }
        }
      } else if (uEspectro >= 0.5 && uHabla > 0.01) {
        // Hades: niebla/aliento espectral saliendo del visor sombrío al hablar.
        vec2 vd = (uv - uBoca.xy) / vec2(0.060, 0.105);
        float vr = length(vd);
        float wisp = vnoise(vec2(uv.x * 36.0, uv.y * 26.0 - uTiempo * 6.0));
        espectral = exp(-vr * vr * 1.25) * (0.45 + 0.55 * wisp) * uHabla;
      }

      // 2. Desplazamiento UV de iris/pupila en ambos ojos calibrados.
      vec2 sh1, sh2;
      float dl1, dl2;
      vec4 o1 = evalOjo(uv, uOjo1, uTilt1, uAbierto, sh1, dl1);
      vec4 o2 = vec4(0.0);
      if (uOjo2.z > 0.001) {
        o2 = evalOjo(uv, uOjo2, uTilt2, uAbierto, sh2, dl2);
      }

      vec2 sampleUv = uv;
      if (o1.x > 0.01 && o1.y < 0.99) sampleUv += sh1 * o1.x * (1.0 - o1.y);
      if (o2.x > 0.01 && o2.y < 0.99) sampleUv += sh2 * o2.x * (1.0 - o2.y);

      vec4 tex = texture2D(uTex, clamp(sampleUv, 0.0, 1.0));
      float outAlpha = max(alphaBase, tex.a);
      if (outAlpha < 0.01) discard;
      vec3 col = tex.rgb;

      // 3. Normal 3D desde el mapa de profundidad para luz direccional y rayos.
      float e = 1.0 / 128.0;
      float dL = texture2D(uProf, uv - vec2(e, 0.0)).r;
      float dR = texture2D(uProf, uv + vec2(e, 0.0)).r;
      float dT = texture2D(uProf, uv - vec2(0.0, e)).r;
      float dB = texture2D(uProf, uv + vec2(0.0, e)).r;
      vec3 N = normalize(vec3((dL - dR) * 5.2 + uGiro * 0.45, (dB - dT) * 5.2 - uCabeceo * 0.35, 1.0));

      // Luz de contorno sutil guiada por la mirada del usuario y tensión en hallazgo crítico.
      vec3 keyDir = normalize(vec3(-0.35 + uMirada.x * 0.55, 0.42 - uMirada.y * 0.38, 0.85));
      float ndl = max(0.0, dot(N, keyDir));
      float rim = pow(1.0 - max(0.0, N.z), 2.4);
      col *= 0.92 + 0.16 * ndl + uEmocion * 0.06;
      col += mix(uOro, vec3(1.0, 0.18, 0.24), uEmocion * 0.72) * rim * (0.065 + uEmocion * 0.22);

      // Destello dinámico real sobre el volumen 3D al caer un rayo.
      if (uFocoFuerza > 0.01) {
        vec3 fDir = normalize(uFocoDir);
        float fWrap = max(0.0, dot(N, fDir) * 0.65 + 0.35);
        float fSpec = pow(max(0.0, dot(N, normalize(fDir + vec3(0.0, 0.0, 1.0)))), 14.0);
        col += (uOro * fWrap * 0.38 + uRelampago * fSpec * 0.72) * uFocoFuerza;
      }

      // 4. Boca abierta natural (cavidad oscura profunda con leve matiz cálido) / aliento espectral.
      col *= 1.0 - lipShade;
      if (mouthCav > 0.001) {
        vec3 cavidad = vec3(0.032, 0.016, 0.018) + mix(uIris, uOro, 0.35) * 0.045 * uHabla;
        if (teethMask > 0.01) {
          cavidad = mix(cavidad, vec3(0.66, 0.62, 0.56), teethMask * 0.68);
        }
        col = mix(col, cavidad, mouthCav * 0.92);
      }
      if (espectral > 0.005) {
        col += mix(uIris, uOro, 0.22) * espectral * 0.78;
      }

      // 5. Párpados anatómicos (muestreados de la propia piel/mármol/bronce del dios, nunca óvalo negro).
      if (o1.y > 0.005) {
        vec3 lidUp = texture2D(uTex, vec2(uOjo1.x, uOjo1.y - uOjo1.w * 1.48)).rgb;
        vec3 lidDn = texture2D(uTex, vec2(uOjo1.x, uOjo1.y + uOjo1.w * 1.48)).rgb;
        vec3 lidCol = mix(lidUp, lidDn, smoothstep(-0.35, 0.55, o1.w)) * 0.82;
        float crease = exp(-pow((abs(o1.w - 0.24 * (1.0 - uAbierto))) * 7.5, 2.0)) * 0.52;
        lidCol *= (1.0 - crease);
        col = mix(col, lidCol, o1.y);
      }
      if (o2.y > 0.005 && uOjo2.z > 0.001) {
        vec3 lidUp2 = texture2D(uTex, vec2(uOjo2.x, uOjo2.y - uOjo2.w * 1.48)).rgb;
        vec3 lidDn2 = texture2D(uTex, vec2(uOjo2.x, uOjo2.y + uOjo2.w * 1.48)).rgb;
        vec3 lidCol2 = mix(lidUp2, lidDn2, smoothstep(-0.35, 0.55, o2.w)) * 0.86;
        float crease2 = exp(-pow((abs(o2.w - 0.24 * (1.0 - uAbierto))) * 7.5, 2.0)) * 0.45;
        lidCol2 *= (1.0 - crease2);
        col = mix(col, lidCol2, o2.y);
      }

      // 6. Pulso del ojo vivo + destello corneal + rebote sutil en la ceja.
      float pulso = 0.86 + 0.14 * sin(uTiempo * 3.1) + 0.18 * uHabla;
      float open1 = o1.x * (1.0 - o1.y);
      if (open1 > 0.01) {
        float irisGlow = exp(-dl1 * dl1 * 4.2) * (0.20 + 0.52 * uFulgor + 0.14 * uHabla) * pulso;
        col += mix(uIris, uOro, uFulgor * 0.45) * irisGlow * open1;
        // Destello corneal fino que sigue la mirada.
        vec2 glintPos = uOjo1.xy + vec2(-uOjo1.z * 0.20 + uMirada.x * uOjo1.z * 0.18, -uOjo1.w * 0.22 + uMirada.y * uOjo1.w * 0.16);
        float gd = length((uv - glintPos) / vec2(uOjo1.z * 0.18, uOjo1.w * 0.26));
        float glint = exp(-gd * gd * 3.2) * (0.55 + 0.45 * uFulgor);
        col += vec3(1.0) * glint * open1;
      }
      // Rebote suave del ojo vivo sobre la cuenca (sin tapar facciones).
      vec2 ed = (uv - uOjo1.xy) / vec2(uOjo1.z * 2.15, uOjo1.w * 2.85);
      float eyeBounce = exp(-dot(ed, ed) * 1.4) * (1.0 - o1.y) * uAbierto;
      col += mix(uIris, uOro, uFulgor * 0.4) * eyeBounce * (0.12 + 0.26 * uFulgor + 0.08 * uHabla) * pulso;

      // 7. Revelación orgánica de fragua (ruido erosionado + borde incandescente, sin banda plana).
      if (uForja < 0.999) {
        float n = vnoise(uv * 11.0 + vec2(0.0, uTiempo * 0.6)) * 0.65 + vnoise(uv * 27.0) * 0.35;
        float umbral = uForja * 1.38 - 0.19;
        float distF = (1.0 - uv.y) * 0.78 + abs(uv.x - 0.5) * 0.24 + (n - 0.5) * 0.32;
        if (distF > umbral) discard;
        float borde = 1.0 - smoothstep(0.0, 0.16, umbral - distF);
        vec3 fuego = mix(uOro, uRelampago, borde * borde);
        col = mix(col, fuego * 1.35, borde * 0.92);
        outAlpha *= smoothstep(0.0, 0.035, umbral - distF);
      }

      gl_FragColor = vec4(col, outAlpha);
    }
  `;

  const crearMotor3D = () => {
    const lienzo = document.createElement("canvas");
    const gl = lienzo.getContext("webgl", { alpha: true, premultipliedAlpha: false, antialias: true });
    if (!gl) return null;

    const compilar = (tipo, src) => {
      const sh = gl.createShader(tipo);
      gl.shaderSource(sh, src);
      gl.compileShader(sh);
      if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) {
        gl.deleteShader(sh);
        return null;
      }
      return sh;
    };
    const vs = compilar(gl.VERTEX_SHADER, VS_3D);
    const fs = compilar(gl.FRAGMENT_SHADER, FS_3D);
    if (!vs || !fs) return null;

    const prog = gl.createProgram();
    gl.attachShader(prog, vs);
    gl.attachShader(prog, fs);
    gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) return null;

    // Malla subdividida 72×72 para verdadero desplazamiento 3D y curvatura de nariz/mandíbula.
    const SEG = 72;
    const verts = [];
    const indices = [];
    for (let y = 0; y <= SEG; y++) {
      const v = y / SEG;
      for (let x = 0; x <= SEG; x++) {
        verts.push(x / SEG, v);
      }
    }
    const stride = SEG + 1;
    for (let y = 0; y < SEG; y++) {
      for (let x = 0; x < SEG; x++) {
        const a = y * stride + x, b = a + 1, c = a + stride, d = c + 1;
        indices.push(a, c, b, b, c, d);
      }
    }
    const vbo = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(verts), gl.STATIC_DRAW);
    const ibo = gl.createBuffer();
    gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, ibo);
    gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, new Uint16Array(indices), gl.STATIC_DRAW);

    const aUv = gl.getAttribLocation(prog, "aUv");
    const u = {};
    for (const nom of [
      "uTex", "uProf", "uGiro", "uCabeceo", "uRespira", "uHabla", "uVocal", "uAnchoBoca", "uEmocion",
      "uBoca", "uJaw", "uNeckY", "uEspectro", "uOjo1", "uTilt1", "uOjo2", "uTilt2",
      "uDientes", "uMirada", "uAbierto", "uFulgor", "uTiempo", "uForja",
      "uFocoDir", "uFocoFuerza", "uIris", "uOro", "uRelampago",
    ]) {
      u[nom] = gl.getUniformLocation(prog, nom);
    }

    const texturas = new Map();
    const asegurarTexturas = (clave, entrada) => {
      if (texturas.has(clave)) return texturas.get(clave);
      const tCol = gl.createTexture();
      gl.bindTexture(gl.TEXTURE_2D, tCol);
      gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL, false);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, entrada.img);

      const tProf = gl.createTexture();
      gl.bindTexture(gl.TEXTURE_2D, tProf);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
      if (entrada.prof) {
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.LUMINANCE, entrada.prof.ancho, entrada.prof.alto, 0, gl.LUMINANCE, gl.UNSIGNED_BYTE, entrada.prof.datos);
      } else {
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.LUMINANCE, 1, 1, 0, gl.LUMINANCE, gl.UNSIGNED_BYTE, new Uint8Array([120]));
      }
      const par = { tCol, tProf };
      texturas.set(clave, par);
      return par;
    };

    gl.enable(gl.DEPTH_TEST);
    gl.depthFunc(gl.LEQUAL);
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);

    return {
      caido: () => gl.isContextLost(),
      dibujar(clave, entrada, cfg, e, tinte, tam) {
        const res = max(220, min(entrada.img.naturalWidth, round(tam * 1.10))); // más grande que el retrato no se vería mejor
        if (lienzo.width !== res || lienzo.height !== res) {
          lienzo.width = lienzo.height = res;
        }
        const par = asegurarTexturas(clave, entrada);
        gl.viewport(0, 0, res, res);
        gl.clearColor(0, 0, 0, 0);
        gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
        gl.useProgram(prog);

        gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
        gl.enableVertexAttribArray(aUv);
        gl.vertexAttribPointer(aUv, 2, gl.FLOAT, false, 0, 0);
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, ibo);

        gl.activeTexture(gl.TEXTURE0);
        gl.bindTexture(gl.TEXTURE_2D, par.tCol);
        gl.uniform1i(u.uTex, 0);

        gl.activeTexture(gl.TEXTURE1);
        gl.bindTexture(gl.TEXTURE_2D, par.tProf);
        gl.uniform1i(u.uProf, 1);

        const ojo = { x: 0, y: 0, abierto: 1, fulgor: 0, ...e.ojo };
        const habla = entre(e.habla ?? 0, 0, 1);
        const vocal = entre(e.vocal ?? 0.5, 0, 1);
        const tiempo = e.tiempo ?? 0;
        const giro = entre(e.giro ?? 0, -0.52, 0.52);
        const cabeceo = entre(e.cabeceo ?? 0, -0.32, 0.32);

        gl.uniform1f(u.uGiro, giro);
        gl.uniform1f(u.uCabeceo, cabeceo);
        gl.uniform1f(u.uRespira, 0.012 * sin(tiempo * 1.15));
        gl.uniform1f(u.uHabla, habla);
        gl.uniform1f(u.uVocal, vocal);
        gl.uniform1f(u.uAnchoBoca, entre(e.anchoBoca ?? 1, 0.55, 1.32));
        gl.uniform1f(u.uEmocion, entre(e.emocion ?? 0, 0, 1));
        gl.uniform3f(u.uBoca, cfg.boca[0], cfg.boca[1], cfg.boca[2]);
        gl.uniform1f(u.uJaw, cfg.jaw);
        gl.uniform1f(u.uNeckY, cfg.neckY);
        gl.uniform1f(u.uEspectro, cfg.espectro);
        gl.uniform4f(u.uOjo1, cfg.ojo[0], cfg.ojo[1], cfg.ojo[2], cfg.ojo[3]);
        gl.uniform1f(u.uTilt1, cfg.ojo[4] ?? 0);
        if (cfg.ojo2) {
          gl.uniform4f(u.uOjo2, cfg.ojo2[0], cfg.ojo2[1], cfg.ojo2[2], cfg.ojo2[3]);
          gl.uniform1f(u.uTilt2, cfg.ojo2[4] ?? 0);
        } else {
          gl.uniform4f(u.uOjo2, 0, 0, 0, 0);
          gl.uniform1f(u.uTilt2, 0);
        }
        gl.uniform1f(u.uDientes, cfg.dientes);
        gl.uniform2f(u.uMirada, entre(ojo.x, -1, 1), entre(ojo.y, -1, 1));
        gl.uniform1f(u.uAbierto, entre(ojo.abierto, 0, 1));
        gl.uniform1f(u.uFulgor, entre(ojo.fulgor ?? 0, 0, 1));
        gl.uniform1f(u.uTiempo, tiempo);
        gl.uniform1f(u.uForja, entre(e.forja ?? 1, 0, 1));

        const fDir = e.foco?.desde ?? [-0.4, 0.5, 0.6];
        gl.uniform3f(u.uFocoDir, fDir[0], fDir[1], fDir[2]);
        gl.uniform1f(u.uFocoFuerza, entre(e.foco?.fuerza ?? 0, 0, 1));
        gl.uniform3f(u.uIris, tinte.iris[0] / 255, tinte.iris[1] / 255, tinte.iris[2] / 255);
        gl.uniform3f(u.uOro, tinte.oro[0] / 255, tinte.oro[1] / 255, tinte.oro[2] / 255);
        gl.uniform3f(u.uRelampago, tinte.relampago[0] / 255, tinte.relampago[1] / 255, tinte.relampago[2] / 255);

        gl.drawElements(gl.TRIANGLES, indices.length, gl.UNSIGNED_SHORT, 0);
        return lienzo;
      },
    };
  };

  // Calcula la posición en pantalla del ojo vivo usando exactamente la misma proyección 3D del shader.
  const proyectarOjo = (cfg, e, cx, cy, lado) => {
    const giro = entre(e.giro ?? 0, -0.52, 0.52);
    const cabeceo = entre(e.cabeceo ?? 0, -0.32, 0.32);
    const px = (cfg.ojo[0] - 0.5) * 2;
    const py = (0.5 - cfg.ojo[1]) * 2;
    const pz = 0.20;
    const roll = -giro * 0.095;
    const cyw = cos(giro), syw = sin(giro), cp = cos(cabeceo), sp = sin(cabeceo), cr = cos(roll), sr = sin(roll);
    const r1x = px * cyw + pz * syw, r1y = py, r1z = -px * syw + pz * cyw;
    const r2x = r1x, r2y = r1y * cp - r1z * sp, r2z = r1y * sp + r1z * cp;
    const r3x = r2x * cr - r2y * sr, r3y = r2x * sr + r2y * cr + 0.012 * sin((e.tiempo ?? 0) * 1.15);
    const persp = 3.1 / max(1, 3.1 - r2z * 0.92);
    return {
      x: cx + r3x * persp * 0.88 * (lado / 2),
      y: cy - r3y * persp * 0.88 * (lado / 2),
      r: max(6, cfg.ojo[2] * lado),
    };
  };

  // Fallback 2D calibrado si WebGL no está disponible (sin óvalos negros duros).
  const pintarFallback2D = (x, entrada, cfg, e, tinte, cx, cy, lado) => {
    const ojo = { x: 0, y: 0, abierto: 1, fulgor: 0, ...e.ojo };
    const ap = entre(ojo.abierto, 0, 1);
    const fulgor = entre(ojo.fulgor ?? 0, 0, 1);
    const rot = (e.giro ?? 0) * 0.04;
    const dx = (e.giro ?? 0) * lado * 0.05;
    const dy = (e.cabeceo ?? 0) * lado * 0.035;
    x.save();
    x.translate(cx + dx, cy + dy);
    x.rotate(rot);
    x.imageSmoothingEnabled = true;
    x.imageSmoothingQuality = "high";
    x.drawImage(entrada.img, -lado / 2, -lado / 2, lado, lado);

    const ex = (cfg.ojo[0] - 0.5) * lado;
    const ey = (cfg.ojo[1] - 0.5) * lado;
    const rx = cfg.ojo[2] * lado;
    const ry = cfg.ojo[3] * lado;
    x.translate(ex, ey);
    x.rotate(cfg.ojo[4] ?? 0);
    if (ap < 0.98) {
      const g = x.createRadialGradient(0, 0, 0, 0, 0, rx * 1.05);
      g.addColorStop(0, `rgba(18, 16, 16, ${(0.85 * (1 - ap)).toFixed(3)})`);
      g.addColorStop(1, "rgba(0,0,0,0)");
      x.fillStyle = g;
      x.beginPath();
      x.ellipse(0, 0, rx * 1.05, ry * 1.05, 0, 0, PI * 2);
      x.fill();
    }
    if (ap > 0.1) {
      x.globalCompositeOperation = "lighter";
      const glow = x.createRadialGradient(ojo.x * rx * 0.2, ojo.y * ry * 0.2, 0, 0, 0, rx * 1.3);
      glow.addColorStop(0, rgba(mezclar(tinte.iris, tinte.oro, fulgor * 0.5), (0.28 + 0.45 * fulgor) * ap));
      glow.addColorStop(1, "rgba(0,0,0,0)");
      x.fillStyle = glow;
      x.beginPath();
      x.ellipse(0, 0, rx * 1.3, ry * 1.5, 0, 0, PI * 2);
      x.fill();
    }
    x.restore();
    return { x: cx + dx + ex, y: cy + dy + ey, r: rx };
  };

  const pintarRetrato = (x, motor3d, clave, e, tinte, px) => {
    const entrada = obtenerImagen(clave);
    const cfg = MODELOS[clave] ?? MODELOS.zeus;
    const lado = px.radio * cfg.escala;
    const cy = px.cy + cfg.dy * px.radio;

    // Aura atmosférica detrás del busto.
    x.save();
    const espalda = x.createRadialGradient(px.cx, px.cy, lado * 0.12, px.cx, px.cy, lado * 0.62);
    espalda.addColorStop(0, rgba(mezclar(tinte.tormenta, tinte.oro, 0.28), 0.26 + 0.22 * (e.destello ?? 0)));
    espalda.addColorStop(0.55, rgba(tinte.tormenta, 0.10 + 0.10 * (e.destello ?? 0)));
    espalda.addColorStop(1, "rgba(0,0,0,0)");
    x.fillStyle = espalda;
    x.beginPath();
    x.arc(px.cx, px.cy, lado * 0.62, 0, PI * 2);
    x.fill();
    x.restore();

    if (!entrada) return null;

    if (motor3d) {
      const tam = lado * 1.16;
      const glCanvas = motor3d.dibujar(clave, entrada, cfg, e, tinte, tam);
      x.save();
      x.imageSmoothingEnabled = true;
      x.imageSmoothingQuality = "high";
      x.drawImage(glCanvas, px.cx - tam / 2, cy - tam / 2, tam, tam);
      x.restore();
      return proyectarOjo(cfg, e, px.cx, cy, tam);
    }
    return pintarFallback2D(x, entrada, cfg, e, tinte, px.cx, cy, lado);
  };

  // ---- fondo, haces volumétricos, nubes y clima ----

  const pintarCielo = (x, ancho, alto, e, tinte, px) => {
    const { cx, cy, radio } = px;
    const t = e.tiempo, lluvia = e.lluvia ?? 0, destello = e.destello ?? 0;

    const fondo = x.createLinearGradient(0, 0, 0, alto);
    fondo.addColorStop(0, "#05070d");
    fondo.addColorStop(0.55, "#030408");
    fondo.addColorStop(1, "#06050a");
    x.fillStyle = fondo;
    x.fillRect(0, 0, ancho, alto);

    const aura = x.createRadialGradient(cx, cy, radio * 0.08, cx, cy, max(ancho, alto) * 0.72);
    const fuerzaAura = 0.28 + 0.20 * destello;
    aura.addColorStop(0, rgba(mezclar(tinte.tormenta, tinte.oro, 0.16), fuerzaAura));
    aura.addColorStop(0.32, rgba(mezclar(tinte.tormenta, tinte.iris, 0.20), 0.14 + 0.12 * destello));
    aura.addColorStop(0.70, rgba(tinte.tormenta, 0.05 + 0.06 * destello));
    aura.addColorStop(1, "rgba(0, 0, 0, 0)");
    x.fillStyle = aura;
    x.fillRect(0, 0, ancho, alto);

    x.save();
    x.translate(cx, cy - radio * 0.15);
    const baseAng = -0.35 + 0.04 * sin(t * 0.18);
    for (let i = 0; i < 5; i++) {
      const ang = baseAng + (i - 2) * 0.24;
      const largo = max(ancho, alto) * 0.95;
      const anchoHaz = radio * (0.14 + 0.08 * (i % 2));
      x.save();
      x.rotate(ang);
      const haz = x.createLinearGradient(0, -largo * 0.55, 0, largo * 0.65);
      const op = (0.025 + 0.020 * sin(t * 0.4 + i * 1.4) + 0.045 * destello);
      haz.addColorStop(0, rgba(tinte.oro, 0));
      haz.addColorStop(0.38, rgba(mezclar(tinte.oro, tinte.tormenta, 0.55), op));
      haz.addColorStop(1, "rgba(0,0,0,0)");
      x.fillStyle = haz;
      x.fillRect(-anchoHaz, -largo * 0.55, anchoHaz * 2, largo * 1.2);
      x.restore();
    }
    x.restore();

    x.save();
    for (let i = 0; i < 7; i++) {
      const s = SEMILLAS[i * 11];
      const nx = ancho * (0.08 + 0.84 * resto(s.a + t * 0.007 * (i % 2 ? 1 : -1) + 10, 1));
      const ny = alto * (0.14 + 0.72 * s.b + 0.03 * sin(t * 0.20 + i));
      const nr = max(ancho, alto) * (0.24 + 0.18 * s.c);
      const nube = x.createRadialGradient(nx, ny, 0, nx, ny, nr);
      nube.addColorStop(0, rgba(destello > 0.1 ? mezclar(tinte.tormenta, tinte.sombra, destello * 0.65) : tinte.tormenta, (0.05 + 0.11 * destello) * (0.45 + 0.55 * lluvia)));
      nube.addColorStop(1, "rgba(0, 0, 0, 0)");
      x.fillStyle = nube;
      x.fillRect(nx - nr, ny - nr, nr * 2, nr * 2);
    }
    x.restore();

    if (lluvia <= 0.02) return;
    const clima = e.clima ?? e.nube?.clima ?? "lluvia";
    const alfa = entre(lluvia, 0, 1.35);
    x.save();
    if (clima === "lluvia") {
      x.lineCap = "round";
      for (let i = 0; i < 120; i++) {
        const s = SEMILLAS[i];
        const cerca = i < 40;
        const vel = (cerca ? 340 : 210) + 340 * s.a;
        const largo = (cerca ? 22 : 12) + 22 * s.b;
        const py = resto(t * vel + s.c * alto * 2, alto + largo * 2) - largo;
        const pxGota = resto(s.d * ancho + py * 0.22 + t * 20, ancho + 80) - 40;
        const op = (cerca ? 0.16 + 0.28 * s.e : 0.08 + 0.18 * s.e) * alfa;
        x.strokeStyle = rgba(cerca ? mezclar(tinte.tormenta, tinte.tinta, 0.35) : tinte.tormenta, op);
        x.lineWidth = (cerca ? 1.2 : 0.7) + s.e * 0.8;
        x.beginPath();
        x.moveTo(pxGota, py);
        x.lineTo(pxGota + largo * 0.22, py + largo);
        x.stroke();
      }
    } else if (clima === "ascuas") {
      x.globalCompositeOperation = "lighter";
      for (let i = 0; i < 110; i++) {
        const s = SEMILLAS[i];
        const cerca = i < 24;
        const vel = (cerca ? 48 : 24) + 64 * s.a;
        const py = alto - resto(t * vel + s.b * alto * 1.4, alto + 40) + 20;
        const pxc = s.c * ancho + sin(t * (0.9 + s.d) + py * 0.015 + i) * (cerca ? 32 : 20);
        const r = (cerca ? 3.2 : 1.0) + 2.2 * s.e;
        const brasa = i % 3 ? tinte.brasa : tinte.oro;
        const op = (cerca ? 0.35 + 0.45 * s.e : 0.22 + 0.55 * s.e) * alfa * (0.55 + 0.45 * sin(t * 5.2 + i));
        const g = x.createRadialGradient(pxc, py, 0, pxc, py, r * 2.4);
        g.addColorStop(0, rgba(mezclar(brasa, [255, 240, 200], 0.45), op));
        g.addColorStop(0.45, rgba(brasa, op * 0.48));
        g.addColorStop(1, "rgba(0,0,0,0)");
        x.fillStyle = g;
        x.beginPath();
        x.arc(pxc, py, r * 2.4, 0, PI * 2);
        x.fill();
      }
    } else if (clima === "olas") {
      x.lineWidth = 1.6;
      for (let fila = 0; fila < 12; fila++) {
        const baseY = (fila + 0.5) / 12 * alto;
        x.strokeStyle = rgba(fila % 2 ? tinte.iris : tinte.tormenta, (0.06 + 0.09 * sin(t * 0.6 + fila)) * alfa);
        x.beginPath();
        for (let sx = 0; sx <= ancho; sx += 20) {
          const sy = baseY + sin(sx * 0.012 + t * 0.9 + fila * 1.3) * 16 + sin(sx * 0.025 - t * 0.5 + fila) * 7;
          if (sx === 0) x.moveTo(sx, sy);
          else x.lineTo(sx, sy);
        }
        x.stroke();
      }
    } else if (clima === "animas") {
      for (let i = 0; i < 28; i++) {
        const s = SEMILLAS[i];
        const pxc = (i + 0.5) / 28 * ancho;
        const yFin = alto - resto(t * (22 + 34 * s.a) + s.b * alto, alto + 140);
        const grad = x.createLinearGradient(pxc, yFin - 105, pxc, yFin + 24);
        grad.addColorStop(0, "rgba(0,0,0,0)");
        grad.addColorStop(0.5, rgba(tinte.tormenta, 0.24 * alfa * (0.5 + 0.5 * s.c)));
        grad.addColorStop(1, "rgba(0,0,0,0)");
        x.strokeStyle = grad;
        x.lineWidth = 2 + 3.4 * s.d;
        x.beginPath();
        for (let k = 0; k <= 8; k++) {
          const yy = yFin - 105 + k * 15;
          const xx = pxc + sin(yy * 0.025 + t * 1.1 + i) * 15;
          if (k === 0) x.moveTo(xx, yy);
          else x.lineTo(xx, yy);
        }
        x.stroke();
      }
    } else if (clima === "telar") {
      const paso = max(36, round(min(ancho, alto) / 14));
      x.lineWidth = 1.1;
      for (let fila = 0; fila < alto; fila += paso) {
        const dir = (fila / paso) % 2 ? -1 : 1;
        const luzX = resto(dir * t * 110 + fila * 3 + ancho * 4, ancho + 220) - 110;
        const grad = x.createLinearGradient(luzX - 95, 0, luzX + 95, 0);
        grad.addColorStop(0, rgba(tinte.tormenta, 0.05 * alfa));
        grad.addColorStop(0.5, rgba(tinte.iris, 0.28 * alfa));
        grad.addColorStop(1, rgba(tinte.tormenta, 0.05 * alfa));
        x.strokeStyle = grad;
        x.beginPath();
        for (let c = 0; c <= ancho; c += paso) {
          x.moveTo(c, fila + 4);
          x.lineTo(c + paso * 0.6, fila + 4);
          x.lineTo(c + paso * 0.6, fila + paso * 0.45);
          x.lineTo(c + paso * 0.25, fila + paso * 0.45);
        }
        x.stroke();
      }
    } else if (clima === "nieve") {
      for (let i = 0; i < 100; i++) {
        const s = SEMILLAS[i];
        const capa = i % 2;
        const vel = (capa ? 20 : 44) + 28 * s.a;
        const py = resto(t * vel + s.b * alto * 1.4, alto + 20) - 10;
        const pxc = resto(s.c * ancho + sin(t * (0.6 + 0.3 * s.d) + py * 0.015 + i) * 22, ancho);
        const r = capa ? 1.4 + s.e : 2.6 + s.e * 2.4;
        const g = x.createRadialGradient(pxc, py, 0, pxc, py, r * 1.6);
        g.addColorStop(0, rgba(tinte.tinta, (capa ? 0.16 : 0.34) * alfa * (0.5 + 0.5 * s.e)));
        g.addColorStop(1, "rgba(0,0,0,0)");
        x.fillStyle = g;
        x.beginPath();
        x.arc(pxc, py, r * 1.6, 0, PI * 2);
        x.fill();
      }
    } else if (clima === "arena") {
      x.lineCap = "round";
      for (let i = 0; i < 85; i++) {
        const s = SEMILLAS[i];
        const vel = 190 + 280 * s.a;
        const largo = 24 + 58 * s.b;
        const pxc = resto(t * vel + s.c * ancho * 1.8, ancho + largo * 2) - largo;
        const py = resto(s.d * alto + sin(t * 0.8 + i) * 14, alto);
        const racha = 0.35 + 0.65 * sin(t * 0.7 + py * 0.01) ** 2;
        x.strokeStyle = rgba(tinte.brasa, (0.09 + 0.24 * s.e) * alfa * racha);
        x.lineWidth = 0.9 + s.e * 1.2;
        x.beginPath();
        x.moveTo(pxc, py);
        x.lineTo(pxc + largo, py + sin(t + i) * 2);
        x.stroke();
      }
    }
    x.restore();
  };

  // ---- halo, marcas y texto en órbita ----

  const pintarHalo = (x, e, tinte, px) => {
    const { cx, cy, radio } = px;
    const halo = e.halo ?? 1;
    if (halo <= 0.01 && !e.onda) return;
    const rIn = radio * HALO, rOut = radio * 1.0, rMid = (rIn + rOut) / 2, grosor = max(2, rOut - rIn);
    const sectores = e.sectores?.length ? e.sectores : [{ estado: "calma" }];
    const inicio = -PI / 2, finEncendido = inicio + PI * 2 * entre(halo, 0, 1);

    x.save();
    x.strokeStyle = rgba(tinte.tormenta, 0.24 * halo);
    x.lineWidth = 1;
    x.beginPath();
    x.arc(cx, cy, rIn - 2, inicio, finEncendido);
    x.stroke();
    x.beginPath();
    x.arc(cx, cy, rOut + 2, inicio, finEncendido);
    x.stroke();

    if (radio > 95 && halo > 0.3) {
      x.strokeStyle = rgba(tinte.tinta, 0.14 * halo);
      x.lineWidth = 1;
      for (let k = 0; k < 48; k++) {
        const ang = inicio + k / 48 * PI * 2;
        if (ang > finEncendido) break;
        const rA = rOut + 3, rB = rOut + (k % 6 === 0 ? 8 : 5);
        x.beginPath();
        x.moveTo(cx + cos(ang) * rA, cy + sin(ang) * rA);
        x.lineTo(cx + cos(ang) * rB, cy + sin(ang) * rB);
        x.stroke();
      }
    }

    const paso = (PI * 2) / sectores.length;
    const hueco = sectores.length > 1 ? 0.035 : 0;
    for (let i = 0; i < sectores.length; i++) {
      const a0 = inicio + i * paso + hueco;
      const a1 = inicio + (i + 1) * paso - hueco;
      if (a0 >= finEncendido) break;
      const lim = min(a1, finEncendido);
      const s = sectores[i];
      x.lineWidth = max(2.2, grosor * 0.28);
      if (s.estado === "calma") {
        x.strokeStyle = rgba(tinte.tormenta, 0.34);
        x.beginPath();
        x.arc(cx, cy, rMid, a0, lim);
        x.stroke();
        const cabeza = inicio + resto(e.tiempo * 0.09, 1) * PI * 2;
        const cola = 0.72;
        for (let k = 0; k < 18; k++) {
          const t0 = cabeza - (k + 1) / 18 * cola;
          const t1 = cabeza - k / 18 * cola;
          x.strokeStyle = rgba(k < 4 ? tinte.relampago : tinte.iris, (1 - k / 18) ** 1.55 * 0.90 * halo);
          x.lineWidth = max(2.2, grosor * 0.34);
          x.beginPath();
          x.arc(cx, cy, rMid, t0, t1);
          x.stroke();
        }
      } else if (s.estado === "hecha") {
        x.strokeStyle = rgba(tinte.tinta, 0.65);
        x.beginPath();
        x.arc(cx, cy, rMid, a0, lim);
        x.stroke();
      } else if (s.estado === "curso") {
        x.strokeStyle = rgba(tinte.iris, 0.25 + 0.16 * sin(e.tiempo * 8));
        x.beginPath();
        x.arc(cx, cy, rMid, a0, lim);
        x.stroke();
        const prog = a0 + (lim - a0) * entre(s.avance ?? 0.5, 0, 1);
        x.strokeStyle = rgba(tinte.iris, 0.96);
        x.shadowColor = rgba(tinte.iris, 0.8);
        x.shadowBlur = 12;
        x.beginPath();
        x.arc(cx, cy, rMid, a0, prog);
        x.stroke();
        x.shadowBlur = 0;
      } else if (s.estado === "error") {
        x.strokeStyle = rgba(tinte.fantasma, 0.95);
        x.beginPath();
        x.arc(cx, cy, rMid, a0, lim);
        x.stroke();
      } else if (s.estado === "espera") {
        x.strokeStyle = rgba(tinte.tormenta, 0.26);
        x.beginPath();
        x.arc(cx, cy, rMid, a0, lim);
        x.stroke();
      }
    }

    if (halo > 0.02 && halo < 0.99) {
      const fx = cx + cos(finEncendido) * rMid, fy = cy + sin(finEncendido) * rMid;
      const g = x.createRadialGradient(fx, fy, 0, fx, fy, max(14, grosor * 1.3));
      g.addColorStop(0, rgba(tinte.relampago, 1));
      g.addColorStop(0.45, rgba(tinte.oro, 0.6));
      g.addColorStop(1, "rgba(0,0,0,0)");
      x.fillStyle = g;
      x.beginPath();
      x.arc(fx, fy, max(14, grosor * 1.3), 0, PI * 2);
      x.fill();
    }

    const texto = (e.texto || "eyeofgod ").trim();
    if (texto && halo > 0.35 && radio > 85) {
      const repite = texto.length < 18 ? `${texto}  ·  ${texto}  ·  ${texto}` : `${texto}  ·  `;
      const tamLetra = max(9, min(14, round(radio * 0.056)));
      x.font = `700 ${tamLetra}px ${getComputedStyle(document.documentElement).getPropertyValue("--codigo") || "monospace"}`;
      x.textAlign = "center";
      x.textBaseline = "middle";
      const rTxt = rOut + tamLetra * 1.15;
      const pasoAng = (tamLetra * 0.80) / rTxt;
      const base = (e.marea ?? 0) * 0.025 + e.tiempo * 0.04;
      x.fillStyle = rgba(mezclar(tinte.tormenta, tinte.tinta, 0.25), 0.58 * entre((halo - 0.35) / 0.45, 0, 1));
      const maxLetras = min(repite.length, floor((PI * 2) / pasoAng) - 1);
      for (let i = 0; i < maxLetras; i++) {
        const ang = inicio + base + i * pasoAng;
        x.save();
        x.translate(cx + cos(ang) * rTxt, cy + sin(ang) * rTxt);
        x.rotate(ang + PI / 2);
        x.fillText(repite[i], 0, 0);
        x.restore();
      }
    }

    for (const m of e.marcas ?? []) {
      const ang = inicio + m.lugar * PI * 2;
      const color = tinte[m.severidad] ?? tinte.oro;
      const largo = (radio * (m.severidad === "critica" ? 0.24 : m.severidad === "alta" ? 0.18 : 0.12)) * (m.crece ?? 1);
      const x0 = cx + cos(ang) * (rIn - 1), y0 = cy + sin(ang) * (rIn - 1);
      const x1 = cx + cos(ang) * (rIn + largo), y1 = cy + sin(ang) * (rIn + largo);
      x.strokeStyle = rgba(color, 0.96);
      x.lineWidth = GRAVES.indexOf(m.severidad) >= 2 ? 3 : 2;
      x.beginPath();
      x.moveTo(x0, y0);
      x.lineTo(x1, y1);
      x.stroke();
      const gr = GRAVES.indexOf(m.severidad) >= 2 ? 3.5 : 2.3;
      x.fillStyle = rgba(color, 0.98);
      x.beginPath();
      x.arc(x1, y1, gr, 0, PI * 2);
      x.fill();
    }

    if (e.onda) {
      const ro = radio * e.onda.r;
      const f = entre(e.onda.fuerza, 0, 1);
      x.strokeStyle = rgba(tinte.iris, f * 0.78);
      x.lineWidth = 1.6 + 3.8 * f;
      x.beginPath();
      x.arc(cx, cy, ro, 0, PI * 2);
      x.stroke();
      x.strokeStyle = rgba(tinte.relampago, f * 0.42);
      x.lineWidth = 1;
      x.beginPath();
      x.arc(cx, cy, ro * 0.96, 0, PI * 2);
      x.stroke();
    }
    x.restore();
  };

  // ---- rayos y armas con plasma aditivo ----

  const quebrar = (x0, y0, x1, y1, semilla, temblor, estilo) => {
    const quiebro = estilo?.quiebro ?? Dioses.RAYO.quiebro, mece = estilo?.mece;
    let pts = [x0, y0, x1, y1];
    for (let nivel = 0; nivel < 5; nivel++) {
      const nuevos = [];
      for (let i = 0; i + 3 < pts.length; i += 2) {
        const ax = pts[i], ay = pts[i + 1], bx = pts[i + 2], by = pts[i + 3];
        const lado = (ruido(semilla + nivel * 17, i + (nivel > 1 ? temblor * 31 : 0)) - 0.5) * quiebro[nivel];
        nuevos.push(ax, ay, (ax + bx) / 2 - (by - ay) * lado, (ay + by) / 2 + (bx - ax) * lado);
      }
      nuevos.push(x1, y1);
      pts = nuevos;
    }
    if (mece) {
      const largo = Math.hypot(x1 - x0, y1 - y0) || 1, nx = (y0 - y1) / largo, ny = (x1 - x0) / largo, n = pts.length / 2 - 1;
      for (let i = 1; i < n; i++) {
        const k = i / n, aparta = mece[0] * 6 * sin(k * PI) * sin(k * mece[1] * 2 * PI + semilla + temblor * 0.55);
        pts[i * 2] += nx * aparta;
        pts[i * 2 + 1] += ny * aparta;
      }
    }
    return pts;
  };

  const trazar = (x, pts, avance, grueso, color, alfa) => {
    const tramos = pts.length / 2 - 1, fin = tramos * entre(avance, 0, 1);
    if (fin <= 0 || alfa <= 0.01) return;
    x.strokeStyle = rgba(color, alfa);
    x.lineWidth = grueso;
    x.lineCap = "round";
    x.lineJoin = "round";
    x.beginPath();
    x.moveTo(pts[0], pts[1]);
    for (let i = 0; i < fin; i++) {
      const parte = min(1, fin - i);
      const ax = pts[i * 2], ay = pts[i * 2 + 1];
      const bx = pts[i * 2 + 2], by = pts[i * 2 + 3];
      x.lineTo(ax + (bx - ax) * parte, ay + (by - ay) * parte);
    }
    x.stroke();
  };

  const pintarRayo = (x, r, tinte, ojoPx, px, cw, ch) => {
    const estilo = r.estilo ?? Dioses.RAYO;
    const vuelta = (r.lugar ?? 0) * 2 * PI, lejos = px.radio * 1.08;
    const de = r.de ? [r.de[0] * cw, r.de[1] * ch] : [ojoPx?.x ?? px.cx, ojoPx?.y ?? px.cy];
    const a = r.a ? [r.a[0] * cw, r.a[1] * ch] : [px.cx + sin(vuelta) * lejos, px.cy - cos(vuelta) * lejos];
    const avance = r.avance ?? 1, fuerza = r.fuerza ?? 1, temblor = r.temblor ?? 0;
    const grueso = max(1.2, (r.grueso ?? estilo.grueso ?? 1) * max(1.4, px.radio * 0.015));
    const ramas = r.ramas ?? estilo.ramas ?? 0;
    const semilla = r.semilla ?? 1;

    x.save();
    x.globalCompositeOperation = "lighter";
    const pintarRama = (pts, av, fr, gr) => {
      trazar(x, pts, av, gr * 9.5, tinte.oro, fr * 0.09);
      trazar(x, pts, av, gr * 4.8, tinte.oro, fr * 0.24);
      trazar(x, pts, av, gr * 2.1, tinte.relampago, fr * 0.65);
      trazar(x, pts, av, gr * 0.85, [255, 255, 255], fr * 0.98);
    };
    const tronco = quebrar(de[0], de[1], a[0], a[1], semilla, temblor, estilo);
    pintarRama(tronco, avance, fuerza, grueso);
    const dx = a[0] - de[0], dy = a[1] - de[1];
    for (let n = 0; n < ramas; n++) {
      const nudo = 6 + floor(ruido(semilla, 40 + n) * 20), sale = nudo / 32;
      if (avance <= sale) continue;
      const giro = (n % 2 ? 1 : -1) * (0.45 + 0.5 * ruido(semilla, 50 + n));
      const largo = 0.22 + 0.2 * ruido(semilla, 60 + n);
      const bx = tronco[nudo * 2], by = tronco[nudo * 2 + 1];
      pintarRama(
        quebrar(bx, by, bx + (dx * cos(giro) - dy * sin(giro)) * largo, by + (dx * sin(giro) + dy * cos(giro)) * largo, semilla + 9 + n, temblor, estilo),
        min(1, (avance - sale) * 2.5), fuerza * 0.62, grueso * 0.62,
      );
    }
    x.restore();
  };

  // ---- rótulo de la intro (grabado metálico) ----

  const pintarRotulo = (x, r, ancho, alto, tinte, tiempo) => {
    const fuerza = entre(r.fuerza ?? 1, 0, 1);
    if (fuerza <= 0.01) return;
    const texto = "EYE OF GOD";
    const tam = max(24, min(round(ancho * 0.090), round(alto * 0.135)));
    const cy = alto * 0.80;
    const forja = entre(r.forja ?? 1, 0, 1);
    const corrido = r.corrido ?? 0;

    x.save();
    x.font = `900 ${tam}px Lapidaria, Georgia, serif`;
    x.textAlign = "center";
    x.textBaseline = "middle";
    const anchoTxt = x.measureText(texto).width;
    const x0 = ancho / 2 - anchoTxt / 2;
    const borde = x0 + anchoTxt * min(1.25, forja * 1.25);

    x.beginPath();
    x.rect(0, cy - tam, borde, tam * 2);
    x.clip();

    if (corrido > 0.06) {
      const desp = corrido * max(2, tam * 0.09) * (0.5 + 0.5 * sin(tiempo * 40));
      x.fillStyle = rgba(tinte.iris, fuerza * 0.55);
      x.fillText(texto, ancho / 2 + desp, cy);
      x.fillStyle = rgba(tinte.fantasma, fuerza * 0.55);
      x.fillText(texto, ancho / 2 - desp, cy);
    }

    x.fillStyle = `rgba(0, 0, 0, ${(0.75 * fuerza).toFixed(3)})`;
    x.fillText(texto, ancho / 2, cy + max(2, tam * 0.06));

    const grad = x.createLinearGradient(0, cy - tam * 0.52, 0, cy + tam * 0.52);
    grad.addColorStop(0, rgba([255, 250, 240], fuerza));
    grad.addColorStop(0.45, rgba(mezclar(tinte.tinta, tinte.oro, 0.30), fuerza));
    grad.addColorStop(0.85, rgba(tinte.oro, fuerza * 0.96));
    grad.addColorStop(1, rgba(mezclar(tinte.oro, [80, 40, 0], 0.45), fuerza));
    x.shadowColor = rgba(tinte.oro, 0.55 * fuerza);
    x.shadowBlur = max(10, tam * 0.36);
    x.fillStyle = grad;
    x.fillText(texto, ancho / 2, cy);
    x.shadowBlur = 0;

    if (forja < 1) {
      x.globalCompositeOperation = "lighter";
      const fGrad = x.createRadialGradient(borde, cy, 0, borde, cy, tam * 1.1);
      fGrad.addColorStop(0, rgba([255, 255, 255], 0.95 * fuerza));
      fGrad.addColorStop(0.35, rgba(tinte.oro, 0.65 * fuerza));
      fGrad.addColorStop(1, "rgba(0,0,0,0)");
      x.fillStyle = fGrad;
      x.fillRect(borde - tam * 1.1, cy - tam * 1.1, tam * 2.2, tam * 2.2);
    }
    x.restore();
  };

  const pintarVineta = (x, ancho, alto) => {
    const v = x.createRadialGradient(ancho / 2, alto / 2, min(ancho, alto) * 0.32, ancho / 2, alto / 2, max(ancho, alto) * 0.72);
    v.addColorStop(0, "rgba(0, 0, 0, 0)");
    v.addColorStop(1, "rgba(0, 0, 0, 0.52)");
    x.fillStyle = v;
    x.fillRect(0, 0, ancho, alto);
  };

  const romper = (x, ancho, alto, fuerza, tiempo, copia) => {
    if (copia.width !== ancho || copia.height !== alto) {
      copia.width = ancho;
      copia.height = alto;
    }
    const cx = copia.getContext("2d");
    cx.clearRect(0, 0, ancho, alto);
    cx.drawImage(x.canvas, 0, 0);
    const vez = floor(tiempo * 20), azar = (n) => ruido(vez * 1.7, n * 3.1);
    for (let n = floor(fuerza * 6); n >= 0; n--) {
      const y0 = floor(azar(n) * alto);
      const h = max(3, floor(azar(n + 20) * alto * 0.055 * (0.4 + fuerza)));
      const dx = round((azar(n + 40) - 0.5) * ancho * 0.10 * fuerza);
      x.drawImage(copia, 0, y0, ancho, h, dx, y0, ancho, h);
    }
  };

  // ---- 3 intros épicas extra: eclipse, forja y grieta ----

  const pintarIntroFondo = (x, ancho, alto, c, tinte, px, tiempo) => {
    if (!c || c.tipo === "tormenta") return;
    const peso = 1 - entre(c.viaje, 0, 1);
    if (peso <= 0.01) return;
    const t = c.t;
    x.save();
    x.globalCompositeOperation = "lighter";

    if (c.tipo === "eclipse") {
      const rSol = px.radio * (0.62 + 0.36 * suave(t / 1.4));
      const corona = x.createRadialGradient(px.cx, px.cy, rSol * 0.72, px.cx, px.cy, rSol * 1.95);
      const fuerza = suave(t / 0.65) * peso;
      corona.addColorStop(0, rgba(tinte.oro, 0));
      corona.addColorStop(0.28, rgba(tinte.oro, 0.72 * fuerza));
      corona.addColorStop(0.42, rgba(mezclar(tinte.oro, tinte.iris, 0.35), 0.38 * fuerza));
      corona.addColorStop(0.75, rgba(tinte.tormenta, 0.14 * fuerza));
      corona.addColorStop(1, "rgba(0,0,0,0)");
      x.fillStyle = corona;
      x.beginPath();
      x.arc(px.cx, px.cy, rSol * 1.95, 0, PI * 2);
      x.fill();

      x.strokeStyle = rgba(mezclar(tinte.oro, [255, 255, 255], 0.55), 0.90 * fuerza);
      x.lineWidth = max(2, px.radio * 0.025);
      x.beginPath();
      x.arc(px.cx, px.cy, rSol, 0, PI * 2);
      x.stroke();

      for (let i = 0; i < 12; i++) {
        const ang = (i / 12) * PI * 2 + tiempo * 0.14;
        const lRay = rSol * (1.28 + 0.42 * (0.5 + 0.5 * sin(tiempo * 1.8 + i * 2.1)));
        const g = x.createLinearGradient(px.cx + cos(ang) * rSol, px.cy + sin(ang) * rSol, px.cx + cos(ang) * lRay, px.cy + sin(ang) * lRay);
        g.addColorStop(0, rgba(tinte.relampago, 0.55 * fuerza));
        g.addColorStop(1, "rgba(0,0,0,0)");
        x.strokeStyle = g;
        x.lineWidth = max(1.5, px.radio * 0.018);
        x.beginPath();
        x.moveTo(px.cx + cos(ang) * (rSol * 0.96), px.cy + sin(ang) * (rSol * 0.96));
        x.lineTo(px.cx + cos(ang) * lRay, px.cy + sin(ang) * lRay);
        x.stroke();
      }
    } else if (c.tipo === "forja") {
      const sube = suave(t / 1.0) * peso;
      const horno = x.createLinearGradient(0, alto, 0, alto * 0.25);
      horno.addColorStop(0, rgba(mezclar(tinte.oro, [255, 80, 15], 0.45), 0.62 * sube));
      horno.addColorStop(0.45, rgba(tinte.oro, 0.22 * sube));
      horno.addColorStop(1, "rgba(0,0,0,0)");
      x.fillStyle = horno;
      x.fillRect(0, 0, ancho, alto);

      x.lineCap = "round";
      for (let i = 0; i < 48; i++) {
        const s = SEMILLAS[i];
        const vel = 220 + 460 * s.a;
        const largo = 14 + 34 * s.b;
        const py = alto - resto(t * vel + s.c * alto * 1.3, alto + largo * 2) + largo;
        const pxc = s.d * ancho + sin(t * 2.2 + i) * 32;
        x.strokeStyle = rgba(i % 3 ? tinte.oro : [255, 240, 195], (0.28 + 0.62 * s.e) * sube);
        x.lineWidth = 1.0 + s.e * 2.0;
        x.beginPath();
        x.moveTo(pxc, py);
        x.lineTo(pxc + sin(t * 2.2 + i) * 5, py + largo);
        x.stroke();
      }
    } else if (c.tipo === "grieta") {
      const abre = suave(t / 0.85) * peso;
      const anchoGrieta = max(2, px.radio * (0.04 + 1.95 * suave((t - 0.55) / 0.85))) * peso;
      const respl = x.createLinearGradient(px.cx - anchoGrieta * 1.6, 0, px.cx + anchoGrieta * 1.6, 0);
      respl.addColorStop(0, "rgba(0,0,0,0)");
      respl.addColorStop(0.28, rgba(tinte.iris, 0.36 * abre));
      respl.addColorStop(0.50, rgba(tinte.relampago, 0.42 * abre));
      respl.addColorStop(0.72, rgba(tinte.fantasma, 0.36 * abre));
      respl.addColorStop(1, "rgba(0,0,0,0)");
      x.fillStyle = respl;
      x.fillRect(px.cx - anchoGrieta * 1.6, 0, anchoGrieta * 3.2, alto);

      for (const lado of [-1, 1]) {
        const pts = quebrar(px.cx + lado * anchoGrieta * 0.55, -20, px.cx + lado * anchoGrieta * 0.55, alto + 20, 77 + lado, floor(tiempo * 16), { quiebro: [0.06, 0.08, 0.06, 0.04, 0.02] });
        trazar(x, pts, min(1, t / 0.55), 16, lado < 0 ? tinte.iris : tinte.fantasma, 0.16 * abre);
        trazar(x, pts, min(1, t / 0.55), 5, lado < 0 ? tinte.iris : tinte.fantasma, 0.58 * abre);
        trazar(x, pts, min(1, t / 0.55), 1.6, [255, 255, 255], 0.92 * abre);
      }
    }
    x.restore();
  };

  const pintarIntroFrente = (x, ancho, alto, c, tinte, px, tiempo) => {
    if (!c || c.tipo === "tormenta") return;
    const peso = 1 - entre(c.viaje, 0, 1);
    if (peso <= 0.01) return;
    const t = c.t;
    x.save();
    x.globalCompositeOperation = "lighter";

    if (c.tipo === "eclipse") {
      const d = (t - c.corona) / 0.55;
      if (d > -0.25 && d < 1.8) {
        const br = exp(-(((d - 0.15) / 0.42) ** 2)) * peso;
        const rSol = px.radio * (0.62 + 0.36 * suave(t / 1.4));
        const dx = px.cx + rSol * 0.72, dy = px.cy - rSol * 0.68;
        const g = x.createRadialGradient(dx, dy, 0, dx, dy, px.radio * 0.95);
        g.addColorStop(0, rgba([255, 255, 255], 0.98 * br));
        g.addColorStop(0.20, rgba(tinte.oro, 0.75 * br));
        g.addColorStop(1, "rgba(0,0,0,0)");
        x.fillStyle = g;
        x.beginPath();
        x.arc(dx, dy, px.radio * 0.95, 0, PI * 2);
        x.fill();
        const flare = x.createLinearGradient(dx - ancho * 0.5, dy, dx + ancho * 0.5, dy);
        flare.addColorStop(0, "rgba(0,0,0,0)");
        flare.addColorStop(0.5, rgba(tinte.relampago, 0.65 * br));
        flare.addColorStop(1, "rgba(0,0,0,0)");
        x.fillStyle = flare;
        x.fillRect(dx - ancho * 0.5, dy - 3, ancho, 6);
      }
    } else if (c.tipo === "forja") {
      for (const hit of [0.5, c.corona]) {
        const age = t - hit;
        if (age > 0 && age < 0.75) {
          const p = age / 0.75;
          const op = (1 - p) ** 1.6 * peso;
          x.strokeStyle = rgba(tinte.oro, 0.75 * op);
          x.lineWidth = max(2, (1 - p) * 10);
          x.beginPath();
          x.ellipse(px.cx, px.cy, px.radio * (0.4 + p * 2.5), px.radio * (0.14 + p * 0.52), 0, 0, PI * 2);
          x.stroke();
        }
      }
    } else if (c.tipo === "grieta") {
      const act = exp(-(((t - 0.85) / 0.58) ** 2)) * peso;
      if (act > 0.04) {
        for (let i = 0; i < 14; i++) {
          const yy = alto * (0.1 + 0.8 * ruido(i, floor(tiempo * 14)));
          const ww = ancho * (0.14 + 0.45 * ruido(i + 12, floor(tiempo * 14)));
          const xx = px.cx - ww / 2 + (ruido(i + 30, 5) - 0.5) * px.radio * 1.4;
          x.fillStyle = rgba(i % 2 ? tinte.iris : tinte.fantasma, 0.24 * act);
          x.fillRect(xx, yy, ww, max(1.5, 4 * act));
        }
      }
    }
    x.restore();
  };

  // Efectos ambientales propios de cada dios alrededor del busto 3D.
  const pintarEfectosDios = (x, clave, tinte, px, tiempo, emocion) => {
    const t = tiempo ?? 0;
    const { cx, cy, radio } = px;
    x.save();
    x.globalCompositeOperation = "lighter";
    if (clave === "kratos" || clave === "kratos_joven") {
      // Brasas y chispas espartanas ascendiendo cerca de los hombros.
      for (let i = 0; i < 16; i++) {
        const s = SEMILLAS[i + 50];
        const py = cy + radio * (0.72 - resto(t * (0.28 + 0.35 * s.a) + s.b, 1) * 1.48);
        const pxP = cx + (s.c - 0.5) * radio * 1.45 + sin(t * 2.2 + i) * radio * 0.06;
        const r = max(1.2, radio * (0.008 + 0.014 * s.d));
        const op = (0.35 + 0.45 * s.e) * (0.65 + 0.35 * emocion) * (0.5 + 0.5 * sin(t * 5 + i));
        const g = x.createRadialGradient(pxP, py, 0, pxP, py, r * 3);
        g.addColorStop(0, rgba([255, 225, 165], op));
        g.addColorStop(0.5, rgba(tinte.oro, op * 0.5));
        g.addColorStop(1, "rgba(0,0,0,0)");
        x.fillStyle = g;
        x.beginPath();
        x.arc(pxP, py, r * 3, 0, PI * 2);
        x.fill();
      }
    } else if (clave === "hades") {
      // Niebla espectral envolviendo la base del yelmo.
      for (let i = 0; i < 8; i++) {
        const s = SEMILLAS[i + 90];
        const pxc = cx + sin(t * (0.45 + 0.3 * s.a) + i * 1.7) * radio * 0.48;
        const py = cy + radio * (0.25 + 0.35 * s.b - resto(t * 0.08 + s.c, 0.5));
        const nr = radio * (0.18 + 0.14 * s.d);
        const g = x.createRadialGradient(pxc, py, 0, pxc, py, nr);
        g.addColorStop(0, rgba(tinte.iris, 0.08 + 0.05 * emocion));
        g.addColorStop(1, "rgba(0,0,0,0)");
        x.fillStyle = g;
        x.fillRect(pxc - nr, py - nr, nr * 2, nr * 2);
      }
    } else if (clave === "zeus") {
      // Micro-arcos eléctricos sutiles alrededor de la corona de laurel.
      const activo = sin(t * 6.5) * sin(t * 2.3) > 0.62 || emocion > 0.25;
      if (activo) {
        const ang = (ruido(floor(t * 9), 7) - 0.5) * PI * 0.9 - PI / 2;
        const ax = cx + cos(ang) * radio * 0.52, ay = cy + sin(ang) * radio * 0.58;
        const pts = quebrar(ax, ay, ax + cos(ang + 0.6) * radio * 0.24, ay + sin(ang + 0.6) * radio * 0.18, floor(t * 14), floor(t * 18), { quiebro: [0.35, 0.25, 0.18, 0.1, 0.05] });
        trazar(x, pts, 1, max(1, radio * 0.008), tinte.iris, 0.72);
        trazar(x, pts, 1, max(0.6, radio * 0.003), [255, 255, 255], 0.95);
      }
    } else if (clave === "poseidon" || clave === "anubis" || clave === "atenea" || clave === "odin") {
      // Motas sutiles (espuma/agua, polvo dorado, sabiduría o runas frías).
      const colorMota = clave === "poseidon" ? tinte.iris : clave === "odin" ? tinte.oro : tinte.relampago;
      for (let i = 0; i < 12; i++) {
        const s = SEMILLAS[i + 120];
        const ang = s.a * PI * 2 + t * (clave === "odin" ? 0.16 : 0.24) * (i % 2 ? 1 : -1);
        const rr = radio * (0.48 + 0.34 * s.b);
        const pxc = cx + cos(ang) * rr;
        const py = cy + sin(ang) * rr * 0.85;
        const op = (0.18 + 0.32 * s.c) * (0.5 + 0.5 * sin(t * 2.5 + i));
        const r = max(1, radio * (0.007 + 0.010 * s.d));
        const g = x.createRadialGradient(pxc, py, 0, pxc, py, r * 2.5);
        g.addColorStop(0, rgba(colorMota, op));
        g.addColorStop(1, "rgba(0,0,0,0)");
        x.fillStyle = g;
        x.beginPath();
        x.arc(pxc, py, r * 2.5, 0, PI * 2);
        x.fill();
      }
    }
    x.restore();
  };

  const ajustarModelo = (clave, cambios) => {
    const cfg = MODELOS[clave];
    if (!cfg || !cambios) return null;
    if (Array.isArray(cambios.ojo)) cfg.ojo = [...cambios.ojo];
    if (Array.isArray(cambios.ojo2)) cfg.ojo2 = [...cambios.ojo2];
    if (Array.isArray(cambios.boca)) cfg.boca = [...cambios.boca];
    return cfg;
  };
  const obtenerModelos = () => JSON.parse(JSON.stringify(MODELOS));

  // ---- interfaz pública ----

  const crear = () => {
    let motor3d = crearMotor3D();
    const copia = document.createElement("canvas");
    return {
      pintar(lienzo, x, e, tinte, cw, ch, quieto, golpe) {
        const ancho = lienzo.width, alto = lienzo.height;
        if (!ancho || !alto) return;
        if (motor3d?.caido()) motor3d = crearMotor3D(); // si la tarjeta gráfica se reinicia, lo suyo se pierde: otro nuevo
        const px = { cx: e.lugar.c * cw, cy: e.lugar.f * ch, radio: e.lugar.radio * ch };
        pintarCielo(x, ancho, alto, e, tinte, px);
        pintarIntroFondo(x, ancho, alto, e.cinematica, tinte, px, e.tiempo);
        pintarHalo(x, e, tinte, px);

        let ojoPx = null;
        const clave = e.escultura ?? e.nube?.dios ?? "zeus";
        if (e.forja !== 0) {
          ojoPx = pintarRetrato(x, motor3d, clave, e, tinte, px);
          pintarEfectosDios(x, clave, tinte, px, e.tiempo, e.emocion ?? 0);
        }

        if (e.cegado) {
          x.fillStyle = `rgba(0, 0, 0, ${(0.36 * entre(e.cegado, 0, 1)).toFixed(3)})`;
          x.fillRect(0, 0, ancho, alto);
        }
        for (const r of e.rayos ?? []) {
          pintarRayo(x, r, tinte, ojoPx, px, cw, ch);
        }
        pintarIntroFrente(x, ancho, alto, e.cinematica, tinte, px, e.tiempo);
        if (e.rotulo) pintarRotulo(x, e.rotulo, ancho, alto, tinte, e.tiempo);
        pintarVineta(x, ancho, alto);
        if (!quieto && golpe > 0.05) romper(x, ancho, alto, golpe, e.tiempo, copia);
      },
    };
  };

  const retratar = (lienzo, dios, tinte) => {
    const tam = 240;
    lienzo.width = lienzo.height = tam;
    const dibujarMini = (entrada) => {
      const cx = lienzo.getContext("2d");
      cx.clearRect(0, 0, tam, tam);
      const bg = cx.createRadialGradient(tam / 2, tam / 2, 12, tam / 2, tam / 2, tam * 0.54);
      bg.addColorStop(0, rgba(mezclar(tinte.tormenta, tinte.oro, 0.20), 0.42));
      bg.addColorStop(1, "#04060a");
      cx.fillStyle = bg;
      cx.fillRect(0, 0, tam, tam);
      if (entrada?.img) {
        const lado = tam * 0.96;
        cx.imageSmoothingEnabled = true;
        cx.imageSmoothingQuality = "high";
        cx.drawImage(entrada.img, (tam - lado) / 2, (tam - lado) / 2, lado, lado);
      }
      pintarVineta(cx, tam, tam);
    };
    const listo = obtenerImagen(dios, (entrada) => dibujarMini(entrada));
    dibujarMini(listo);
  };

  return { crear, retratar, registrarImagenes, ajustarModelo, obtenerModelos };
})();
