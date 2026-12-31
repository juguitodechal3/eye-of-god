"use strict";
(() => {
  const de = (id) => document.getElementById(id);
  const svg = de("lienzo");
  const { nodos, aristas, ruta_critica } = JSON.parse(de("datos").textContent);
  const porId = new Map(nodos.map((n) => [n.id, Object.assign(n, { hijos: [], vecinos: new Set() })]));
  const raiz = nodos[0], ruta = ruta_critica.map((id) => porId.get(id));
  const enlaces = aristas.map((l) => [porId.get(l.de), porId.get(l.a)]);
  for (const [a, b] of enlaces) { a.vecinos.add(b); b.vecinos.add(a); }

  // ---- qué es cada cosa ----
  const TIPO = {
    programa: { nombre: "Programa", radio: 20 }, host: { nombre: "Subdominio", varios: "Subdominios", radio: 9 }, ip: { nombre: "Equipo", varios: "Equipos", radio: 8 },
    puerto: { nombre: "Puerto", varios: "Puertos", radio: 5 }, web: { nombre: "Sitio", varios: "Sitios", radio: 8 }, hallazgo: { nombre: "Fallo", radio: 9 },
  };
  const GRAVEDAD = ["", "info", "baja", "media", "alta", "critica"];
  const SEVERIDAD = { critica: "crítico", alta: "alto", media: "medio", baja: "bajo", info: "informativo" };
  const forma = (tipo) => {
    const r = TIPO[tipo].radio;
    if (tipo === "ip") return `M${-r} ${-r}H${r}V${r}H${-r}Z`;
    if (tipo === "hallazgo") return `M0 ${-r}L${r} 0L0 ${r}L${-r} 0Z`;
    return `M${-r} 0a${r} ${r} 0 1 0 ${2 * r} 0a${r} ${r} 0 1 0 ${-2 * r} 0Z`;
  };

  // ---- de quién cuelga cada uno ----
  // Un equipo con varios nombres va en medio de todos ellos. Lo demás, de quien lleva a él primero.
  const colgar = (hijo, padre) => {
    if (hijo === raiz || hijo.padre) return;
    hijo.padre = padre;
    padre.hijos.push(hijo);
  };
  for (const equipo of nodos.filter((n) => n.tipo === "ip")) {
    const nombres = [...equipo.vecinos].filter((v) => v.tipo === "host");
    if (nombres.length < 2) continue;
    colgar(equipo, raiz);
    for (const nombre of nombres) colgar(nombre, equipo);
  }
  for (const [a, b] of enlaces) colgar(b, a);
  const medirGravedad = (n) => { n.peor = n.hijos.reduce((peor, hijo) => Math.max(peor, medirGravedad(hijo)), GRAVEDAD.indexOf(n.severidad)); return n.peor; };
  medirGravedad(raiz);
  // Si todo cuelga de un solo equipo, es él quien va en el centro, y el programa a su lado como uno más.
  const camino = [raiz];
  while (camino.at(-1).hijos.length === 1) camino.push(camino.at(-1).hijos[0]);
  const centro = camino.pop();
  centro.padre = undefined;
  camino.reduceRight((padre, n) => {
    Object.assign(n, { padre, hijos: [] });
    padre.hijos.push(n);
    return n;
  }, centro);
  const visible = (n) => !de("solo-fallos").checked || n.peor > 0 || n === raiz;

  // ---- lo que ocupa cada nombre ----
  const LETRA = 12, RENGLON = 14, CABEN = 24, RENGLONES = 3;
  const regla = document.createElement("canvas").getContext("2d");
  regla.font = `${LETRA}px ${getComputedStyle(document.body).fontFamily}`;
  const partir = (texto) => { // en renglones parecidos: cada palabra, en el que le toca por donde cae. Entero se ve al pulsarlo
    const renglones = Array(Math.ceil(texto.length / CABEN)).fill("");
    let leido = 0;
    for (const palabra of texto.match(/[^ ./:-]{1,24}[ ./:-]*|[ ./:-]+/g) ?? []) {
      renglones[Math.floor((leido + palabra.length / 2) / texto.length * renglones.length)] += palabra;
      leido += palabra.length;
    }
    if (renglones.length > RENGLONES) renglones[RENGLONES - 1] += "…";
    return renglones.slice(0, RENGLONES).filter(Boolean);
  };
  for (const n of nodos) {
    n.radio = TIPO[n.tipo].radio;
    n.renglones = partir(n.etiqueta);
    n.ancho = Math.max(2 * n.radio, ...n.renglones.map((r) => regla.measureText(r).width)) + 14;
    n.alto = 2 * n.radio + n.renglones.length * RENGLON + 12;
  }

  // ---- dónde va cada uno ----
  // Alrededor de cada cosa, en espiral, lo que cuelga de ella: lo más grave, más cerca. Luego se apartan los nombres que se pisan.
  const marco = { ancho: 1, alto: 1 };
  const medirMarco = () => Object.assign(marco, { ancho: svg.clientWidth || 1, alto: svg.clientHeight || 1 });
  medirMarco();
  const GIRO = Math.PI * (3 - Math.sqrt(5)); // el de los girasoles: girando siempre esto, ninguno queda detrás de otro
  const repartir = (n, holgura) => {
    n.suyos = n.hijos.filter(visible);
    n.sitio = n.ancho * n.alto * holgura;
    for (const hijo of n.suyos) n.sitio += repartir(hijo, holgura);
    n.suyos.sort((a, b) => b.peor - a.peor || b.sitio - a.sitio);
    return n.sitio;
  };
  const rodear = (n, apaisado) => {
    let ocupado = n.sitio - n.suyos.reduce((suma, hijo) => suma + hijo.sitio, 0);
    n.suyos.forEach((hijo, i) => {
      const lejos = Math.max(Math.sqrt((ocupado + hijo.sitio / 2) / Math.PI), n.radio + Math.sqrt(hijo.sitio / Math.PI));
      hijo.x = n.x + Math.cos(i * GIRO) * lejos * apaisado;
      hijo.y = n.y + Math.sin(i * GIRO) * lejos / apaisado;
      ocupado += hijo.sitio;
      rodear(hijo, apaisado);
    });
  };
  const MAS_ALTO = 2 * TIPO.programa.radio + RENGLONES * RENGLON + 12;
  const apartar = (orden) => {
    let pisados = 0;
    orden.sort((a, b) => a.y - b.y); // así cada uno solo se compara con los de su altura
    orden.forEach((a, i) => {
      for (let j = i + 1; j < orden.length && orden[j].y - a.y < (a.alto + MAS_ALTO) / 2; j++) {
        const b = orden[j];
        const x = (a.ancho + b.ancho) / 2 - Math.abs(b.x - a.x);
        const y = (a.alto + b.alto) / 2 - Math.abs(b.y - a.y);
        if (x <= 1 || y <= 1) continue;
        pisados++;
        const eje = x < y ? "x" : "y";
        const m = (Math.min(x, y) / 2 + 0.5) * (b[eje] < a[eje] ? -1 : 1); // medio píxel de más, o no acabaría nunca
        a[eje] -= m;
        b[eje] += m;
      }
    });
    return pisados;
  };
  const colocar = (estos) => {
    [centro.x, centro.y] = [0, 0];
    repartir(centro, estos.length < 500 ? 1.5 : 2.2); // el sitio de cada nombre, en veces lo que ocupa: con miles, apretarlos tardaría
    rodear(centro, Math.sqrt(marco.ancho / marco.alto)); // el conjunto, con la forma de la ventana
    const tope = performance.now() + 1000; // con miles de equipos sobra; con decenas de miles, más vale que se abra aunque se pise alguno
    while (apartar(estos) && performance.now() < tope);
    for (const n of estos) n.y += n.radio + 6 - n.alto / 2; // de donde va la caja a donde va el punto, que tiene debajo su nombre
  };

  // ---- el dibujo ----
  const poner = (dentro, etiqueta, atributos, texto = "") => {
    const nuevo = document.createElementNS(svg.namespaceURI, etiqueta);
    for (const [nombre, valor] of Object.entries(atributos)) nuevo.setAttribute(nombre, valor);
    nuevo.textContent = texto;
    dentro.append(nuevo);
    return nuevo;
  };
  const mundo = poner(svg, "g", {});
  const lineas = Object.fromEntries(["radios", "cruces", "ramas", "senaladas"].map((cuales) => [cuales, poner(mundo, "path", { class: cuales })]));
  for (const [i, n] of nodos.entries()) {
    n.dibujo = poner(mundo, "g", { class: `nodo ${n.tipo} ${n.severidad}`, "data-n": i });
    poner(n.dibujo, "path", { class: "figura", d: forma(n.tipo) });
  }
  const escribir = (n) => { // cada nombre, cuando hace falta: escribirlos todos de golpe es lo que más tarda
    if (n.escrito) return;
    n.escrito = true;
    const texto = poner(n.dibujo, "text", { y: n.radio });
    for (const renglon of n.renglones) poner(texto, "tspan", { x: 0, dy: `${RENGLON / LETRA}em` }, renglon);
  };
  const trazar = (cuales, parejas) => lineas[cuales].setAttribute("d", parejas.map(([a, b]) => `M${a.x.toFixed(1)} ${a.y.toFixed(1)}L${b.x.toFixed(1)} ${b.y.toFixed(1)}`).join(""));
  const dibujar = () => {
    for (const n of nodos) {
      n.dibujo.classList.toggle("oculta", !visible(n));
      n.dibujo.setAttribute("transform", `translate(${n.x.toFixed(1)} ${n.y.toFixed(1)})`);
    }
    const cuales = { radios: [], cruces: [], ramas: [] };
    for (const [a, b] of enlaces) {
      if (visible(a) && visible(b)) cuales[b.padre !== a && a.padre !== b ? "cruces" : a === raiz && !b.peor ? "radios" : "ramas"].push([a, b]);
    }
    for (const [nombre, parejas] of Object.entries(cuales)) trazar(nombre, parejas);
    lineas.radios.setAttribute("stroke-opacity", Math.min(1, 40 / cuales.radios.length)); // mil rayas saliendo del centro lo taparían
  };

  // ---- moverse ----
  const LEGIBLE = 0.7; // más de lejos, los nombres ya no se leen
  const vista = { x: 0, y: 0, cerca: 1 };
  const mirar = (x, y, cerca) => {
    Object.assign(vista, { x, y, cerca: Math.min(4, Math.max(0.02, cerca)) });
    mundo.setAttribute("transform", `translate(${marco.ancho / 2} ${marco.alto / 2}) scale(${vista.cerca}) translate(${-vista.x} ${-vista.y})`);
    const lejos = vista.cerca < LEGIBLE;
    svg.classList.toggle("de-lejos", lejos);
    svg.style.setProperty("--bulto", Math.max(1, LEGIBLE / vista.cerca));
    const [ancho, alto] = [marco.ancho / 2 / vista.cerca + 200, marco.alto / 2 / vista.cerca + 60];
    if (!lejos) for (const n of nodos) if (Math.abs(n.x - x) < ancho && Math.abs(n.y - y) < alto) escribir(n);
  };
  const acercar = (veces, x = 0, y = 0) => { // lo que hay bajo el puntero se queda donde está
    const antes = vista.cerca, luego = Math.min(4, Math.max(0.02, antes * veces));
    mirar(vista.x + x / antes - x / luego, vista.y + y / antes - y / luego, luego);
  };
  const encuadre = (estos) => { // desde dónde y cómo de cerca se ven todos
    const [x0, y0, x1, y1] = estos.reduce(([x0, y0, x1, y1], n) => [Math.min(x0, n.x - n.ancho / 2), Math.min(y0, n.y - n.radio), Math.max(x1, n.x + n.ancho / 2), Math.max(y1, n.y + n.alto - n.radio)], [Infinity, Infinity, -Infinity, -Infinity]);
    return [(x0 + x1) / 2, (y0 + y1) / 2, Math.min(1.5, 0.96 * marco.ancho / (x1 - x0), 0.96 * marco.alto / (y1 - y0))];
  };

  // ---- elegir, buscar y resaltar ----
  let elegido, resaltada = false, encontrados = [];
  const crear = (etiqueta, texto = "") => Object.assign(document.createElement(etiqueta), { textContent: texto });
  const muestra = (n) => {
    const dibujo = document.createElementNS(svg.namespaceURI, "svg");
    dibujo.setAttribute("viewBox", "-12 -12 24 24");
    dibujo.setAttribute("class", `muestra ${n.tipo} ${n.severidad}`);
    poner(dibujo, "path", { class: "figura", d: forma(n.tipo), transform: `scale(${n.tipo === "programa" ? 0.5 : 1})` });
    return dibujo;
  };
  const describir = (n) => {
    const TOPE = 60;
    const vecinos = [...n.vecinos].sort((a, b) => b.peor - a.peor);
    const lista = crear("ul");
    for (const v of vecinos.slice(0, TOPE)) {
      const boton = crear("button", v.etiqueta), fila = crear("li");
      boton.type = "button";
      boton.prepend(muestra(v));
      boton.addEventListener("click", () => ir(v));
      fila.append(boton);
      lista.append(fila);
    }
    if (vecinos.length > TOPE) lista.append(crear("li", `Y ${vecinos.length - TOPE} más`));
    const que = [TIPO[n.tipo].nombre, SEVERIDAD[n.severidad]].filter(Boolean).join(" ");
    de("detalle").replaceChildren(crear("h2", n.etiqueta), crear("p", que), ...(n.detalle ? [crear("p", n.detalle)] : []), lista);
  };
  const senalar = () => {
    const parejas = resaltada ? ruta.slice(1).map((n, i) => [ruta[i], n]) : [];
    if (elegido) for (const v of elegido.vecinos) if (visible(v)) parejas.push([elegido, v]);
    trazar("senaladas", parejas);
    svg.classList.toggle("con-ruta", resaltada);
    svg.classList.toggle("apagado", resaltada || encontrados.length > 0);
  };
  const elegir = (n) => {
    elegido?.dibujo.classList.remove("elegido");
    elegido = n;
    if (n) {
      escribir(n);
      n.dibujo.classList.add("elegido");
      describir(n);
    } else {
      de("detalle").replaceChildren(crear("p", "Pulsa un punto para ver qué es y con qué se relaciona. Arrastra para moverte y usa la rueda para acercarte."));
    }
    senalar();
  };
  const presentar = () => { // entero, si así se lee; si no, por lo más grave
    const vistos = nodos.filter(visible), primero = ruta.at(-1) ?? centro;
    colocar(vistos);
    dibujar();
    elegir(elegido && visible(elegido) ? elegido : undefined);
    const entero = encuadre(vistos);
    mirar(...(entero[2] < LEGIBLE ? [primero.x, primero.y, 0.85] : entero));
  };
  const ir = (n) => {
    if (!visible(n)) de("solo-fallos").click();
    elegir(n);
    mirar(n.x, n.y, Math.max(vista.cerca, 1));
  };
  const plano = (texto) => texto.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();
  const buscar = () => {
    const texto = plano(de("buscar").value.trim());
    encontrados = texto ? nodos.filter((n) => plano(`${n.etiqueta} ${n.detalle}`).includes(texto)) : [];
    const cuales = new Set(encontrados);
    for (const n of nodos) n.dibujo.classList.toggle("coincide", cuales.has(n));
    de("cuantos").textContent = !texto ? "" : !encontrados.length ? "Nada con ese nombre" : encontrados.length === 1 ? "1 encontrado" : `${encontrados.length} encontrados`;
    senalar();
  };

  // ---- los mandos ----
  de("buscar").addEventListener("input", buscar);
  de("buscar").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && encontrados.length) ir(encontrados[(encontrados.indexOf(elegido) + 1) % encontrados.length]);
  });
  de("solo-fallos").addEventListener("change", presentar);
  de("solo-fallos").closest("label").hidden = !raiz.peor;
  de("ruta").hidden = !ruta.length;
  for (const n of [raiz, ...ruta]) {
    escribir(n);
    n.dibujo.classList.toggle("en-ruta", ruta.includes(n));
  }
  de("ruta").addEventListener("click", () => {
    resaltada = !resaltada;
    de("ruta").setAttribute("aria-pressed", resaltada);
    if (resaltada) mirar(...encuadre(ruta));
    senalar();
  });
  de("entero").addEventListener("click", () => mirar(...encuadre(nodos.filter(visible))));
  de("mas").addEventListener("click", () => acercar(1.4));
  de("menos").addEventListener("click", () => acercar(1 / 1.4));
  svg.addEventListener("wheel", (e) => {
    e.preventDefault();
    const { left, top } = svg.getBoundingClientRect();
    acercar(Math.exp(-e.deltaY * (e.deltaMode ? 0.05 : 0.0015)), e.clientX - left - marco.ancho / 2, e.clientY - top - marco.alto / 2);
  }, { passive: false });
  let arrastre, movido = false;
  svg.addEventListener("pointerdown", (e) => {
    arrastre = [e.clientX, e.clientY];
    movido = false;
  });
  addEventListener("pointermove", (e) => {
    if (!arrastre) return;
    const [x, y] = [e.clientX - arrastre[0], e.clientY - arrastre[1]];
    if (!movido && Math.hypot(x, y) < 5) return; // un pulso que tiembla sigue siendo pulsar
    movido = true;
    arrastre = [e.clientX, e.clientY];
    mirar(vista.x - x / vista.cerca, vista.y - y / vista.cerca, vista.cerca);
  });
  for (const fin of ["pointerup", "pointercancel"]) addEventListener(fin, () => { arrastre = undefined; });
  svg.addEventListener("click", (e) => {
    if (!movido) elegir(nodos[e.target.closest(".nodo")?.dataset.n]);
  });
  svg.addEventListener("keydown", (e) => {
    const paso = 80 / vista.cerca;
    const [x, y] = { ArrowLeft: [-paso, 0], ArrowRight: [paso, 0], ArrowUp: [0, -paso], ArrowDown: [0, paso] }[e.key] ?? [0, 0];
    if (x || y) mirar(vista.x + x, vista.y + y, vista.cerca);
    else if (e.key === "+" || e.key === "-") acercar(e.key === "+" ? 1.4 : 1 / 1.4);
    else return;
    e.preventDefault();
  });
  addEventListener("resize", () => {
    medirMarco();
    mirar(vista.x, vista.y, vista.cerca);
  });

  // ---- al abrir ----
  const apuntar = (texto, cuales) => {
    if (!cuales.length) return;
    const fila = crear("li", `${texto}: ${cuales.length}`);
    fila.prepend(muestra(cuales[0]));
    de("leyenda").append(fila);
  };
  for (const tipo of ["host", "ip", "puerto", "web"]) apuntar(TIPO[tipo].varios, nodos.filter((n) => n.tipo === tipo));
  for (const severidad of Object.keys(SEVERIDAD)) apuntar(`Fallos ${SEVERIDAD[severidad]}s`, nodos.filter((n) => n.tipo === "hallazgo" && n.severidad === severidad));
  presentar();
})();
