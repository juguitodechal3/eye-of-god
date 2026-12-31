"use strict";
/* La ventana: pregunta, enseña y nada más. Las frases con datos las escribe el servidor, y lo que venga
   del objetivo entra siempre como texto, nunca como HTML. */
addEventListener("load", async () => { // y no antes: WebKit no espera a los estilos, y el dibujo saca de ellos sus colores
  const de = (id) => document.getElementById(id);
  const crear = (etiqueta, atributos, ...hijos) => {
    const nodo = ["svg", "text"].includes(etiqueta) ? document.createElementNS("http://www.w3.org/2000/svg", etiqueta) : document.createElement(etiqueta);
    for (const [nombre, valor] of Object.entries(atributos ?? {})) {
      if (valor !== false && valor !== undefined) nodo.setAttribute(nombre, valor === true ? "" : valor);
    }
    nodo.append(...hijos.filter((hijo) => hijo || hijo === 0));
    return nodo;
  };
  const escribir = (nodo, texto) => {
    if (nodo.textContent !== String(texto)) nodo.textContent = texto;
  };
  const PRONTO = 700, LATIDO = 30_000, MAXIMO = 500; // ms entre preguntas con un escaneo en marcha y sin él; hallazgos a la vista

  // ---- hablar con el programa ----

  // La clave llega detrás de la almohadilla. Se queda en esta pestaña y se quita de la vista.
  const seAbre = location.hash.length > 1;
  if (seAbre) {
    sessionStorage.setItem("clave", location.hash.slice(1));
    history.replaceState(null, "", "/");
  }
  const clave = sessionStorage.getItem("clave") ?? "";

  const pedir = async (orden, datos) => {
    const cabeceras = { "X-Clave": clave, ...(datos && { "Content-Type": "application/json" }) };
    const respuesta = await fetch(`/api/${orden}`, { headers: cabeceras, ...(datos && { method: "POST", body: JSON.stringify(datos) }) })
      .catch(() => { throw new Error("El programa se ha cerrado. Ábrelo otra vez: lo escaneado está guardado."); });
    const contenido = await respuesta.json();
    if (!respuesta.ok) throw Object.assign(new Error(contenido.error), { campo: contenido.campo });
    return contenido;
  };
  const averia = (error) => escribir(de("averia"), error?.message ?? "");
  /* Lo que hace un botón. Mientras tanto no se puede pulsar otra vez. */
  const alPulsar = (boton, hacer) => boton.addEventListener("click", async () => {
    boton.disabled = true;
    averia();
    await Promise.resolve().then(hacer).catch(averia);
    boton.disabled = false;
  });

  // ---- pantallas ----

  let gustos = { silencio: true }, mira = "zeus", dioses = null, comoVenia = null; // quién mira y cómo: se elige en «Personalizar»
  await pedir("gustos").then((todo) => { ({ gustos, mira, dioses, como_venia: comoVenia } = todo); }).catch(averia);
  const colores = () => (gustos.colores in Dioses ? gustos.colores : mira); // los que lleva puestos: los suyos o los de otro
  document.documentElement.dataset.colores = colores();
  const ojo = Arte.montar(de("ojo"), de("figura"), () => { if (gustos.truenos) son.tronar(); });
  const son = Sonido.abrir(gustos, () => {
    probar({ silencio: true });
    guardarYa().then(() => averia(new Error("El sonido de este equipo no responde, así que lo dejo en silencio.")));
  });
  const nombre = document.title;
  let pantalla = "inicio", volverA = "inicio", portada = null, severidades = {}, ritmos = {};
  const ir = (cual) => {
    pantalla = document.body.dataset.vista = cual;
    for (const otra of ["inicio", "vivo", "informe", "personalizar"]) document.getElementById(otra).hidden = otra !== cual;
    averia();
    firmar();
    verCharla();
    scrollTo(0, 0);
    const foco = cual === "inicio" ? de("objetivo") : document.getElementById(`titulo-${cual}`);
    foco.focus({ preventScroll: true });
  };
  /* El nombre del dios bajo su retrato, con su título o, durante unos segundos, con el fallo que acaba de caer. */
  const FIRMA = 6000; // ms
  let firma = 0;
  const firmar = (que) => {
    if (!dioses) return;
    clearTimeout(firma);
    document.body.toggleAttribute("data-golpe", Boolean(que));
    escribir(de("cartela").firstChild, dioses[mira].nombre);
    escribir(de("cartela").lastChild, que || dioses[mira].titulo);
    if (que) firma = setTimeout(firmar, FIRMA);
  };
  const gravedad = (cual) => {
    const [inicial, ...resto] = severidades[cual][0];
    return crear("span", { class: `sev ${cual}` }, inicial.toUpperCase() + resto.join(""));
  };
  const sev = (cual, cuantos, etiqueta = "li") => crear(etiqueta, { class: `sev ${cual}`, "data-cero": !cuantos }, crear("b", null, String(cuantos)), severidades[cual][Number(cuantos !== 1)]);

  // ---- la entrada ----

  /* Al abrir el programa, y cuando se pida. Se puede escribir desde el principio, y cualquier tecla, clic o rueda la corta. */
  const cortar = () => { if (ojo.saltar()) son.callar(); };
  const presentar = () => {
    const cuerpo = document.body.dataset, entrada = de("entrada").dataset;
    const pasos = {
      nombre() { entrada.paso = "nombre"; },
      lineas() { entrada.paso = "lineas"; },
      viaje() { entrada.paso = ""; },
      entrada() {
        entrada.paso = "";
        cuerpo.lista = "entra";
        if (pantalla === "inicio") mirarCampo();
      },
      fin() {
        delete cuerpo.entrada;
        de("entrada").hidden = true;
      },
    };
    if (portada) saludar(portada);
    delete cuerpo.lista;
    cuerpo.entrada = "";
    de("entrada").hidden = false;
    for (const suceso of ["keydown", "pointerdown", "wheel"]) addEventListener(suceso, cortar, { once: true, capture: true, passive: true });
    son.presentar(mira);
    ojo.presentar({ nombre: de("marca").textContent.split("\n"), espera: son.espera, alPaso(cual) { son.paso(cual); pasos[cual]?.(); } });
  };
  const saludar = ({ herramientas, anteriores: [ultimo, ...otros] }) => {
    de("arranque").replaceChildren(...herramientas.map((h) => crear("li", { class: h.lista && "lista" }, crear("b", null, h.nombre), h.lista ? "lista" : "sin instalar")));
    de("memoria").replaceChildren(...(ultimo ? [crear("b", null, `${otros.length + 1} ${otros.length ? "escaneos guardados" : "escaneo guardado"}`), crear("span", null, `El último, ${ultimo.programa}`)] : [crear("b", null, "Listo para el primero")]));
  };

  // ---- escaneo nuevo ----

  let semillas = [];
  const pedido = de("pedido"), objetivo = de("objetivo"), explica = de("explica"), consejo = [...explica.children];
  const elegido = (campo) => pedido.elements[campo].value;
  const conSubdominios = () => !de("parte").hidden && elegido("subdominios") === "si";
  const marcada = (casilla) => pedido.elements[casilla].checked && !pedido.elements[casilla].disabled;
  const sinSemillas = () => {
    semillas = [];
    de("semillas-fichero").value = "";
    escribir(de("semillas-info"), "");
  };
  const leer = () => ({
    ...Object.fromEntries(new FormData(pedido)), subdominios: conSubdominios(), puertos: marcada("puertos"), formularios: marcada("formularios"), tocar: marcada("tocar"), semillas,
    cuentas: marcada("entrar") ? [...de("lista-cuentas").children].map((fila) => Object.fromEntries([...fila.querySelectorAll("input")].map((campo) => [campo.dataset.que, campo.value]))) : [],
  });

  de("semillas-fichero").addEventListener("change", async ({ target }) => {
    perdonar("semillas");
    const archivo = target.files?.[0];
    if (!archivo) return sinSemillas();
    if (archivo.size > 900 * 1024) {
      semillas = [];
      escribir(de("semillas-info"), "");
      return fallar({ campo: "semillas", message: "El fichero es demasiado grande (máximo 900 KB)." });
    }
    try {
      const { tipo, total, semillas: rutas } = await pedir("importar", { contenido: await archivo.text() });
      semillas = rutas;
      escribir(de("semillas-info"), `${rutas.length} de ${total} rutas listas (${tipo}).`);
    } catch (error) {
      semillas = [];
      escribir(de("semillas-info"), "");
      fallar({ campo: "semillas", message: error.message });
    }
  });

  const fallar = (error) => {
    const donde = error.campo && document.getElementById(`error-${error.campo}`);
    if (!donde) return averia(error);
    escribir(donde, error.message);
    if (de("mas").contains(donde)) de("mas").open = true;
    const campo = pedido.elements[error.campo];
    (campo instanceof RadioNodeList ? campo[0] : campo.querySelector("input") ?? campo).focus();
    donde.scrollIntoView({ block: "nearest" });
  };
  const perdonar = (campo) => {
    const donde = document.getElementById(`error-${campo}`);
    if (donde) escribir(donde, "");
  };

  /* Qué se va a mirar, con palabras, antes de mirarlo. */
  const contar = ({ miras, evitas, dominios, avisos }) => {
    const separa = miras.some((cosa) => cosa.includes(",")) ? "; " : ", ";
    const lista = (que, cosas) => crear("p", null, `${que} `, ...cosas.slice(0, 6).flatMap((cosa, i) => [i > 0 && (i === cosas.length - 1 ? " y " : separa), crear("b", null, cosa)]), cosas.length > 6 ? ` y ${cosas.length - 6} más.` : ".");
    explica.replaceChildren(...(miras.length ? [lista(miras.length > 1 ? "Se mirarán" : "Se mirará", miras)] : consejo),
      ...(evitas.length ? [lista("No se tocará", evitas)] : []), ...avisos.map((aviso) => crear("p", { class: "cuidado" }, aviso)));
    de("parte").hidden = !dominios.length;
    if (dominios.length) {
      const uno = dominios.length === 1 && dominios[0];
      escribir(de("parte-solo"), uno ? `Solo ${uno}` : "Solo esos nombres");
      escribir(de("parte-todo"), uno ? `${uno} y todos sus subdominios` : "Esos nombres y todos sus subdominios");
    }
  };
  let turno = 0, pausa = 0;
  const explicar = async () => {
    const este = ++turno;
    try {
      const alcance = await pedir("alcance", { objetivo: objetivo.value, evitar: elegido("evitar"), subdominios: conSubdominios() });
      if (este === turno) contar(alcance);
    } catch (error) {
      if (este !== turno) return;
      if (error.campo === "objetivo") explica.replaceChildren(crear("p", null, error.message)); // aún se está escribiendo: no es hora de reñir
      else fallar(error);
    }
  };
  const mirarCampo = () => {
    const caja = objetivo.getBoundingClientRect(), letra = parseFloat(getComputedStyle(objetivo).fontSize) * 0.6;
    ojo.mirar(caja.x + Math.min(caja.width, 20 + (objetivo.selectionStart ?? 0) * letra), caja.y + caja.height / 2);
  };
  const escribirHalo = (texto = objetivo.value.trim()) => ojo.poner({ texto: `${texto || gustos.halo || "eyeofgod"} `, sectores: [], marcas: [], animo: "calma" });

  /* Solo se puede marcar lo que de verdad se hará. Lo que se quiso vuelve en cuanto se pueda otra vez. */
  const quiso = { puertos: false, formularios: false, tocar: false, entrar: false };
  const repasarCasillas = () => {
    const permiso = elegido("permiso"), pasivo = elegido("modo") === "pasivo";
    const puede = { puertos: permiso !== "laboratorio", tocar: ["laboratorio", "mio"].includes(permiso) }; // en un laboratorio ya se miran todos
    for (const [cual, si] of Object.entries(quiso)) {
      const casilla = pedido.elements[cual], libre = puede[cual] ?? true;
      casilla.disabled = pasivo || !libre;
      casilla.checked = !pasivo && (libre ? si : cual === "puertos");
    }
    de("cuentas").hidden = !marcada("entrar");
    de("semillas-fichero").disabled = pasivo;
  };
  /* Una cuenta para entrar: con su clave, o con la cookie de una sesión que ya se tenga abierta. */
  const CUENTA = [["sitio", "Página donde se entra", "https://acme.com/entrar"], ["usuario", "Usuario", ""], ["clave", "Contraseña", ""], ["pegado", "O la cookie de tu sesión", "sesion=8f3a…"]];
  const otraCuenta = () => {
    const quitar = crear("button", { type: "button" }, "Quitar esta cuenta");
    const fila = crear("li", null, ...CUENTA.map(([que, dice, ejemplo]) => crear("label", { class: "campo" }, crear("span", null, dice),
      crear("input", { type: ["clave", "pegado"].includes(que) ? "password" : "text", "data-que": que, placeholder: ejemplo, autocomplete: "new-password", spellcheck: "false", autocapitalize: "none" }))), quitar);
    quitar.addEventListener("click", () => {
      fila.remove();
      if (!de("lista-cuentas").children.length) sinCuentas();
    });
    de("lista-cuentas").append(fila);
    fila.querySelector("input").focus();
  };
  const sinCuentas = () => {
    de("lista-cuentas").replaceChildren();
    quiso.entrar = false;
    repasarCasillas();
    perdonar("cuentas");
  };
  de("otra-cuenta").addEventListener("click", otraCuenta);

  /* Lo que publica un programa de recompensas, puesto en su sitio. Lo que solo dice con palabras hay que leerlo. */
  const sinTraer = () => {
    de("traido").replaceChildren();
    de("traido").hidden = true;
    perdonar("leido");
  };
  alPulsar(de("traer"), async () => {
    perdonar("detalle");
    const t = await pedir("traer", { direccion: de("detalle").value }).catch((error) => fallar(Object.assign(error, { campo: "detalle" })));
    if (!t) return;
    sinTraer();
    for (const campo of ["objetivo", "evitar", "ritmo", "nombre"]) pedido.elements[campo].value = t[campo];
    de("traido").append(crear("p", null, t.resumen), ...t.avisos.map((aviso) => crear("p", { class: "cuidado" }, aviso)), ...(t.por_leer.length ? [
      crear("p", { class: "cuidado" }, "Esto no se puede tocar, y solo lo dice con palabras. Escribe en «No tocar» las direcciones que sean:"), crear("ul", null, ...t.por_leer.map((que) => crear("li", null, que))),
      crear("label", null, crear("input", { type: "checkbox", name: "leido" }), crear("span", null, "Leído, y lo que hacía falta ya está en «No tocar»"))] : []));
    de("traido").hidden = false;
    if (t.por_leer.length) de("mas").open = true;
    escribirHalo();
    await explicar();
  });

  objetivo.addEventListener("input", () => { escribirHalo(); mirarCampo(); });
  objetivo.addEventListener("focus", mirarCampo);
  pedido.addEventListener("input", ({ target }) => {
    perdonar(target.name);
    if (de("cuentas").contains(target)) perdonar("cuentas");
    averia();
    if (target.name in quiso) quiso[target.name] = target.checked;
    if (["permiso", "modo", ...Object.keys(quiso)].includes(target.name)) repasarCasillas();
    if (target.name === "entrar" && target.checked && !de("lista-cuentas").children.length) otraCuenta();
    if (["objetivo", "evitar", "subdominios"].includes(target.name)) {
      clearTimeout(pausa);
      pausa = setTimeout(explicar, target.name === "evitar" ? 900 : 180);
    }
    if (target.name === "permiso") {
      const { pide, ejemplo } = target.dataset;
      de("detalle-caja").hidden = !pide;
      escribir(de("detalle-que"), pide ?? "");
      de("detalle").placeholder = ejemplo ?? "";
      de("ritmo").placeholder = ritmos[target.value] ?? ritmos[""] ?? "";
      de("traer").hidden = target.value !== "recompensas";
      if (de("traer").hidden) sinTraer();
      perdonar("detalle");
    }
  });
  /* Sin permiso, ese perfil no lo toca: por qué puedes mirarlo solo lo sabes tú. Sin ritmo, el de serie de cada permiso. */
  const PERFILES = {
    rapido:      { permiso: "",            modo: "normal",   puertos: false, formularios: false, tocar: false, ritmo: "" },
    recompensas: { permiso: "recompensas", modo: "normal",   puertos: true,  formularios: false, tocar: false, ritmo: "5" },
    laboratorio: { permiso: "laboratorio", modo: "normal",   puertos: true,  formularios: true,  tocar: true,  ritmo: "" },
    auditoria:   { permiso: "encargo",     modo: "profundo", puertos: true,  formularios: true,  tocar: false, ritmo: "8" },
  };
  de("perfiles").addEventListener("click", ({ target }) => {
    const boton = target.closest("button[data-perfil]");
    const cfg = boton && PERFILES[boton.dataset.perfil];
    if (!cfg) return;
    const pRadio = pedido.querySelector(`input[name="permiso"][value="${cfg.permiso}"]`);
    if (pRadio) {
      pRadio.checked = true;
      pRadio.dispatchEvent(new Event("input", { bubbles: true }));
    }
    const mRadio = pedido.querySelector(`input[name="modo"][value="${cfg.modo}"]`);
    if (mRadio) mRadio.checked = true;
    for (const c of ["puertos", "formularios", "tocar"]) quiso[c] = cfg[c];
    pedido.elements.ritmo.value = cfg.ritmo;
    if (cfg.permiso === "recompensas" && !de("parte").hidden) {
      const sub = pedido.querySelector('input[name="subdominios"][value="si"]');
      if (sub) sub.checked = true;
    }
    repasarCasillas();
    explicar();
  });
  pedido.addEventListener("submit", async (suceso) => {
    suceso.preventDefault();
    for (const caja of pedido.querySelectorAll(".fallo")) escribir(caja, "");
    averia();
    if (pedido.elements.leido?.checked === false) return fallar({ campo: "leido", message: "Lee lo que no se puede tocar y marca la casilla." });
    de("escanear").disabled = true;
    try {
      const { id } = await pedir("escanear", { ...leer(), cola: true });
      sinCuentas(); // las claves no se quedan ni aquí
      sinSemillas();
      if (id) empezar({ id }); else { ir("vivo"); latir(); }
    } catch (error) {
      ojo.sobresalto(0.5);
      fallar(error);
    }
    de("escanear").disabled = false;
  });
  document.addEventListener("pointermove", ({ clientX, clientY }) => { if (["inicio", "personalizar"].includes(pantalla)) ojo.mirar(clientX, clientY); }, { passive: true });

  // ---- escaneos anteriores ----

  const anterior = (e) => {
    const encontrados = Object.entries(e.severidades).filter(([, n]) => n);
    const boton = e.terminado ? crear("button", { type: "button", "aria-label": `Repetir el escaneo de ${e.programa}` }, "Repetir") : crear("button", { type: "button", "aria-label": `Seguir el escaneo de ${e.programa}` }, "Seguir");
    alPulsar(boton, async () => empezar(await pedir(e.terminado ? "repetir" : "seguir", { id: e.id })));
    const abrir = crear("button", { type: "button", class: "anterior" }, crear("b", null, e.programa), e.objetivo !== e.programa && crear("small", null, e.objetivo), crear("small", null, e.cuando + (e.terminado ? "" : ". Sin terminar")));
    alPulsar(abrir, () => abrirInforme(e));
    return crear("li", null, abrir, boton, encontrados.length > 0 && crear("ul", { class: "recuento" }, ...encontrados.map(([s, n]) => sev(s, n))));
  };
  const cargarInicio = async () => {
    const inicio = portada = await pedir("inicio");
    ({ severidades, ritmos } = inicio);
    de("lista-anteriores").replaceChildren(...inicio.anteriores.map(anterior));
    de("anteriores").hidden = !inicio.anteriores.length;
    if (!de("entrada").hidden) saludar(inicio);
  };
  const rotular = () => {
    de("hay-otro").hidden = !vivo?.trabaja;
    escribir(de("escanear"), vivo?.trabaja || vivo?.esperan ? "Poner en la cola" : "Escanear");
  };
  const irAlInicio = async () => {
    ir("inicio");
    rotular();
    document.title = nombre;
    escribirHalo();
    await cargarInicio();
  };
  de("marca").addEventListener("click", (suceso) => {
    suceso.preventDefault();
    irAlInicio().catch(averia);
  });
  alPulsar(de("otro"), async () => { await irAlInicio(); objetivo.select(); });
  alPulsar(de("ir-al-vivo"), () => { ir("vivo"); return latir(); });

  // ---- escaneo en marcha ----

  let vivo = null, reloj = 0, turnoLatido = 0; // { id, informe, programa, trabaja, animo, vistos, desde, fases, esperan, sevs, hosts, notas, cola, acabados, hechas }
  const empezar = ({ id }) => {
    estrenar(id);
    if (gustos.truenos || gustos.avisos) son.preparar(mira);
    vivo.recien = true; // uno brevísimo puede haber acabado antes de mirarlo por primera vez
    ir("vivo");
    ojo.sobresalto(1);
    return latir();
  };
  const estrenar = (id) => {
    vivo = { id, vistos: 0, trabaja: true };
    for (const lista of ["fases", "fichas", "lista-hallazgos", "lista-notas", "severidades"]) document.getElementById(lista).replaceChildren();
    de("sin-nombre").hidden = true;
    if (pantalla === "vivo") verCharla(); // ha entrado el siguiente de la cola: ya no se habla del de antes
  };
  const latir = async () => {
    clearTimeout(reloj);
    const este = ++turnoLatido;
    try {
      const ahora = await pedir(`avance?desde=${vivo?.vistos ?? 0}`);
      if (este !== turnoLatido) return; // ya se ha vuelto a preguntar: esto se pintaría dos veces
      if (ahora.id && ahora.id !== vivo?.id) { // empezó en otra ventana, o esta acaba de abrirse
        const nuevo = !vivo && ahora.animo === "trabajo", sobraba = vivo?.vistos > 0;
        estrenar(ahora.id);
        if (nuevo) { ir("vivo"); cortar(); }
        if (sobraba) return latir();
      }
      if (ahora.id) pintar(ahora);
      if (de("averia").dataset.corte) { averia(); delete de("averia").dataset.corte; }
    } catch (error) {
      if (este !== turnoLatido) return;
      averia(error);
      de("averia").dataset.corte = "si";
    }
    reloj = setTimeout(latir, vivo?.trabaja ? PRONTO : LATIDO);
  };

  const tiempo = (segundos) => {
    const [h, m, s] = [segundos / 3600, segundos / 60 % 60, segundos % 60].map(Math.floor), dos = (n) => String(n).padStart(2, "0");
    return h ? `${h}:${dos(m)}:${dos(s)}` : `${m}:${dos(s)}`;
  };
  setInterval(() => { if (vivo?.trabaja && vivo.desde) escribir(de("reloj"), tiempo((performance.now() - vivo.desde) / 1000)); }, 250);

  /* La fase en curso, arriba y siempre en el mismo sitio. La barra avanza sin saltos; si no se sabe cuánto falta, va y viene. */
  const pintarAhora = (fases) => {
    const cual = fases.findIndex((f) => f.estado === "curso"), { titulo, avance: a } = fases[cual] ?? {};
    de("ahora").hidden = !vivo.trabaja;
    if (cual < 0) return;
    escribir(de("ahora-fase"), titulo);
    escribir(de("ahora-cual"), `Fase ${cual + 1} de ${fases.length}`);
    escribir(de("ahora-que"), a ? [a.titulo, a.total && `${a.hechos} de ${a.total}`, a.detalle].filter(Boolean).join(", ") : "\u00a0");
    const barra = de("barra");
    if (barra.dataset.fase !== titulo) { // otra fase empieza de cero, no marcha atrás
      const nueva = crear("span");
      barra.replaceChildren(nueva);
      barra.dataset.fase = titulo;
      nueva.getBoundingClientRect();
    }
    barra.classList.toggle("sin-fin", !a?.total);
    barra.style.setProperty("--hecho", a?.total ? Math.min(1, a.hechos / a.total) : 0);
  };
  const pintarFases = (fases) => {
    vivo.fases ??= fases.map((f) => {
      const partes = { fila: crear("li"), duracion: crear("time"), resumen: crear("small") };
      partes.fila.append(crear("b", null, f.titulo), partes.duracion, partes.resumen);
      de("fases").append(partes.fila);
      return partes;
    });
    fases.forEach((f, i) => {
      const { fila, duracion, resumen } = vivo.fases[i];
      if (fila.className !== f.estado) {
        if (f.estado === "curso") escribir(de("novedades"), f.titulo);
        fila.className = f.estado;
        if (f.estado === "curso") fila.setAttribute("aria-current", "step"); else fila.removeAttribute("aria-current");
      }
      escribir(duracion, f.duracion);
      escribir(resumen, f.resumen);
    });
  };

  /* Los que ya estaban no saltan a su sitio nuevo: se apartan. */
  const apartar = (filas, hacer) => {
    const antes = filas.map((fila) => fila.offsetTop);
    hacer();
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    filas.forEach((fila, i) => fila.animate([{ transform: `translateY(${antes[i] - fila.offsetTop}px)` }, { transform: "none" }], { duration: 380, easing: "cubic-bezier(0.2, 0.7, 0.2, 1)" }));
  };
  const pintarHallazgos = (nuevos, primeros) => {
    if (!nuevos.length) return;
    const lista = de("lista-hallazgos");
    apartar(primeros ? [] : [...lista.children].slice(0, 12), () => {
      for (const h of nuevos) {
        lista.prepend(crear("li", { class: !primeros && "nueva", "data-sev": h.severidad }, gravedad(h.severidad), crear("b", null, h.titulo), crear("code", null, h.donde)));
        vivo.marcas.push({ lugar: h.lugar, severidad: h.severidad });
      }
    });
    while (lista.children.length > MAXIMO) lista.lastChild.remove();
    de("mas-hallazgos").hidden = vivo.vistos <= MAXIMO;
    if (primeros) return;
    const criticos = nuevos.filter((h) => h.severidad === "critica");
    if (criticos.length) return castigar(criticos);
    ojo.sobresalto(0.5, nuevos.at(-1).lugar);
    if (gustos.avisos) son.tronar();
  };
  /* Un fallo crítico nuevo: el dios saca su arma, suena a él y lo firma con su nombre. */
  const castigar = (criticos) => {
    const { titulo, lugar } = criticos.at(-1), que = criticos.length > 1 ? `${criticos.length} fallos críticos` : titulo;
    ojo.castigar(lugar);
    ojo.emocion?.("critica", 6);
    if (gustos.truenos || gustos.avisos) son.castigar(mira);
    escribir(de("novedades"), `Crítico: ${que}`);
    if (pantalla === "vivo") firmar(que);
  };

  const ficha = (h) => crear("li", null, crear("h3", null, h.host), h.ip && crear("code", null, h.ip), h.fallos && crear("p", { class: `sev ${h.severidad}` }, crear("span", null, h.fallos)),
    h.senales && crear("p", null, h.senales), h.tecnologias && crear("p", { class: "datos" }, h.tecnologias), h.puertos && crear("p", { class: "datos" }, h.puertos));
  const enCola = ({ numero, programa, que }) => {
    const quitar = crear("button", { type: "button", "aria-label": `Quitar ${programa} de la cola` }, "Quitar");
    alPulsar(quitar, async () => { await pedir("quitar", { numero }); await latir(); });
    return crear("li", null, crear("div", null, crear("b", null, programa), crear("small", null, que)), quitar);
  };
  const yaAcabado = (escaneo) => {
    const abrir = crear("button", { type: "button", "aria-label": `Ver el informe de ${escaneo.programa}` }, "Ver el informe");
    alPulsar(abrir, () => abrirInforme(escaneo));
    return crear("li", null, crear("div", null, crear("b", null, escaneo.programa), crear("small", null, escaneo.resumen)), abrir);
  };
  /* Los nombres que solo conoce el escaneo: sin apuntarlos en el equipo, el navegador no sabe abrirlos. */
  const CABEN = 3;
  const mirarNombres = async () => {
    const este = vivo, { faltan, nombres } = await pedir(`nombres?id=${encodeURIComponent(este.id)}`);
    if (este !== vivo) return;
    const uno = nombres.length === 1, dichos = [...nombres.slice(0, CABEN), ...(nombres.length > CABEN ? [`${nombres.length - CABEN} más`] : [])];
    if (faltan.length) escribir(de("sin-nombre-que"), `${new Intl.ListFormat("es").format(dichos)} no ${uno ? "está" : "están"} en tu /etc/hosts: tu navegador no sabrá ${uno ? "abrirlo" : "abrirlos"}.`);
    escribir(de("apuntar-ya"), uno ? "Añadirlo" : "Añadirlos");
    de("apuntar-ya").hidden = !faltan.length;
    if (faltan.length || de("sin-nombre").hidden) de("sin-nombre").hidden = !faltan.length;
  };
  alPulsar(de("apuntar-ya"), async () => {
    const { ordenes } = await pedir(`nombres?id=${encodeURIComponent(vivo.id)}`);
    await pedir("apuntar", { id: vivo.id }).catch((error) => { throw new Error(`${error.message} También puedes hacerlo tú: ${ordenes.join(" ; ")}`); });
    escribir(de("sin-nombre-que"), "Hecho: tu navegador ya sabe abrirlos.");
    de("apuntar-ya").hidden = true;
  });
  /* Solo si ha cambiado: así no se pierde lo que se tenga seleccionado. */
  const alCambiar = (cual, valor, hacer) => {
    const texto = JSON.stringify(valor);
    if (vivo[cual] === texto) return;
    vivo[cual] = texto;
    hacer(valor);
  };

  const pintar = (a) => {
    const primeros = !vivo.marcas, antes = vivo.animo;
    vivo.marcas ??= [];
    Object.assign(vivo, { informe: a.informe, programa: a.programa, animo: a.animo, trabaja: a.animo === "trabajo", vistos: a.total, desde: performance.now() - a.segundos * 1000, esperan: a.cola.length });
    escribir(de("titulo-vivo"), a.programa);
    escribir(de("que-es"), a.que);
    escribir(de("reloj"), tiempo(a.segundos));
    escribir(de("trafico"), a.trafico);
    escribir(de("encontrado"), a.encontrado);
    pintarAhora(a.fases);
    pintarFases(a.fases);
    pintarHallazgos(a.hallazgos, primeros);
    de("hallazgos").hidden = !a.total;
    const antesHabia = JSON.parse(vivo.sevs ?? "null");
    alCambiar("sevs", a.severidades, (cuantos) => {
      de("severidades").replaceChildren(...Object.values(cuantos).some(Boolean) ? Object.entries(cuantos).map(([s, n]) => sev(s, n)) : []);
      if (antesHabia) Object.entries(cuantos).forEach(([s, n], i) => de("severidades").children[i]?.classList.toggle("sube", n > antesHabia[s]));
    });
    alCambiar("hosts", a.hosts, (hosts) => { de("fichas").replaceChildren(...hosts.map(ficha)); de("empezar").hidden = !hosts.length; });
    alCambiar("notas", a.notas, (notas) => { de("lista-notas").replaceChildren(...notas.map((n) => crear("li", null, n))); de("notas").hidden = !notas.length; });

    alCambiar("acabados", a.acabados, (acabados) => { de("lista-acabados").replaceChildren(...acabados.map(yaAcabado)); de("acabados").hidden = !acabados.length; });
    alCambiar("cola", a.cola, (cola) => { de("lista-cola").replaceChildren(...cola.map(enCola)); de("cola").hidden = !cola.length; });
    alCambiar("hechas", a.fases.filter((f) => !["espera", "curso"].includes(f.estado)).length, () => { mirarNombres().catch(() => {}); }); // es solo una ayuda: si falla, el panel lo dirá

    for (const [caja, texto] of [[de("resumen"), a.resumen], [de("aviso"), a.aviso], [de("cola-aviso"), a.cola_aviso]]) { escribir(caja, texto); caja.hidden = !texto; }
    de("parar").hidden = !vivo.trabaja;
    de("ver-informe").hidden = vivo.trabaja;
    de("seguir-cola").hidden = !a.cola_quieta;
    de("seguir").hidden = !["parado", "error"].includes(a.animo);
    de("repetir").hidden = !["fin", "nadie"].includes(a.animo);
    if (!vivo.trabaja) escribir(de("parar"), "Parar y guardar");
    de("reloj").hidden = de("trafico").hidden = !vivo.trabaja; // al acabar ya lo dice el resumen
    if (antes !== a.animo) { // mientras trabaja, primero lo que va llegando; al acabar, por dónde empezar y lo más grave arriba
      const orden = Object.keys(severidades), lista = de("lista-hallazgos");
      if (vivo.trabaja) de("empezar").before(de("hallazgos"));
      else {
        de("hallazgos").before(de("empezar"));
        lista.append(...[...lista.children].sort((x, y) => orden.indexOf(x.dataset.sev) - orden.indexOf(y.dataset.sev)));
      }
    }
    if ((antes === "trabajo" || (!antes && vivo.recien)) && !vivo.trabaja) {
      if (["fin", "nadie"].includes(a.animo) && gustos.voz !== "nada") charla.sobre(vivo.id).then(charla.contar).catch(averia);
      escribir(de("novedades"), a.resumen);
      ojo.sobresalto(1);
      if (document.activeElement === document.body && pantalla === "vivo") de("ver-informe").focus();
    }

    if (pantalla === "inicio") rotular();
    if (pantalla !== "vivo") return;
    document.title = vivo.trabaja ? `Escaneando ${a.programa}` : a.programa;
    const sectores = a.fases.map((f) => ({ estado: f.estado === "interrumpida" ? "omitida" : f.estado, avance: f.avance?.total ? f.avance.hechos / f.avance.total : 0 }));
    ojo.poner({ texto: a.ultimas.length ? `${a.ultimas.join(" ")} ` : `${a.programa} `, sectores, marcas: vivo.marcas, animo: a.animo });
  };

  de("parar").addEventListener("click", async () => {
    escribir(de("parar"), "Parando…");
    await pedir("parar", {}).then(latir, averia);
  });
  for (const orden of ["seguir", "repetir"]) alPulsar(document.getElementById(orden), async () => empezar(await pedir(orden, { id: vivo.id })));
  alPulsar(de("seguir-cola"), async () => empezar(await pedir("seguir-cola", {})));

  // ---- la charla con el dios ----

  const FUERA = ["claude", "api", "gemini", "grok", "openai", "compat"]; // las que se llevan algo a otro sitio
  let abierto = {}, conCharla = false, voces = null; // el informe que se ve ({ id, informe, programa }), si el dios está a su lado y quién puede pensar por él
  const botonVoz = de("voz-leer"), conVoz = "speechSynthesis" in window;
  let leyendo = false, ultimoDicho = "", yaLeido = "";
  const callarVoz = () => {
    if (conVoz) speechSynthesis.cancel();
  };
  const decirEnVoz = (texto) => {
    if (!conVoz || !leyendo || gustos.silencio || !texto) return;
    const limpio = texto.replace(/```[\s\S]*?```/g, " código omitido ").replace(/[*`#]/g, "").trim();
    if (!limpio) return;
    yaLeido = texto;
    callarVoz();
    const u = new SpeechSynthesisUtterance(limpio);
    u.lang = "es-ES";
    speechSynthesis.speak(u);
  };
  const actualizarVoz = () => {
    botonVoz.hidden = !conVoz || gustos.silencio;
    botonVoz.setAttribute("aria-pressed", leyendo);
    escribir(botonVoz, leyendo ? "Dejar de leer" : "Leer en voz alta");
    if (!leyendo || gustos.silencio) callarVoz();
  };
  actualizarVoz();
  botonVoz.addEventListener("click", () => {
    leyendo = !leyendo;
    actualizarVoz();
    if (leyendo && ultimoDicho && yaLeido !== ultimoDicho) decirEnVoz(ultimoDicho);
  });
  de("callar").addEventListener("click", callarVoz);

  const charla = Charla.montar({ de, crear, escribir, pedir, averia, alHablar(piensa, dicho) {
    ojo.hablar(piensa, dicho);
    ultimoDicho = dicho;
    if (!piensa && dicho && yaLeido !== dicho) decirEnVoz(dicho);
    if (piensa && dicho && !vivo?.trabaja) ojo.poner({ texto: `${dicho.slice(-160).replace(/\s+/g, " ")} ` }); // lo que dice gira a su alrededor
  } });
  const verCharla = () => {
    const sobre = pantalla === "vivo" ? vivo?.id : pantalla === "informe" && conCharla && abierto.id, se_ve = Boolean(sobre && dioses && gustos.voz !== "nada");
    de("charla").hidden = !se_ve;
    document.body.toggleAttribute("data-charla", se_ve);
    de("hablar").hidden = !dioses || gustos.voz === "nada";
    de("hablar").setAttribute("aria-pressed", se_ve);
    ojo.dormir(pantalla === "informe" && !se_ve);
    if (!se_ve) {
      callarVoz();
      return Promise.resolve();
    }
    contarAdonde();
    return charla.sobre(sobre).catch(averia);
  };
  /* Adónde va lo que se le cuenta a quien piensa por él. */
  const contarAdonde = async () => {
    voces ??= (await pedir("voces").catch(() => ({}))).voces;
    const { llega = "", falta = "", llave: suya } = voces?.[gustos.voz] ?? {};
    llave.poner(gustos.voz, suya, falta);
    for (const [caja, texto, toca] of [["llega", llega, true], ["falta", falta, !suya], ["adonde", llega, FUERA.includes(gustos.voz)]]) {
      escribir(document.getElementById(caja), texto);
      document.getElementById(caja).hidden = !texto || !toca;
    }
  };
  de("pregunta").addEventListener("focus", () => {
    const { x, y, width, height } = de("pregunta").getBoundingClientRect();
    ojo.mirar(x + width / 2, y + height / 2);
  });
  alPulsar(de("hablar"), async () => {
    conCharla = !conCharla;
    if (conCharla) await cerrarPanel(); // los dos a la vez no dejan sitio al informe
    await verCharla();
    if (conCharla) await charla.contar();
  });

  // ---- informe ----

  let viendoGrafo = false;
  const ponerPagina = (src) => {
    const marco = de("pagina"), nuevo = marco.cloneNode(); // uno nuevo cada vez: así no se cuela en el historial
    nuevo.src = src;
    marco.replaceWith(nuevo);
  };
  const activarInforme = () => {
    viendoGrafo = false;
    de("ver-grafo").setAttribute("aria-pressed", false);
    escribir(de("ver-grafo"), "Ver grafo");
  };
  const cargarInforme = () => {
    activarInforme();
    ponerPagina(abierto.informe);
  };
  const panel = Panel.montar({ de, crear, escribir, pedir, averia, alPulsar, gravedad, async alIr(fallo) {
    if (matchMedia("(max-width: 55rem)").matches) await cerrarPanel(); // ahí el panel tapa el informe
    if (viendoGrafo) {
      activarInforme();
      ponerPagina(`${abierto.informe}#fallo-${fallo}`);
    } else {
      de("pagina").contentWindow.location.replace(`${abierto.informe}#fallo-${fallo}`);
    }
  } });
  const cerrarPanel = async () => {
    if (!panel.abierto) return;
    de("repasar").setAttribute("aria-expanded", false);
    const este = abierto;
    if (await panel.cerrar() && este === abierto) cargarInforme(); // con lo que se ha marcado
  };
  const abrirInforme = ({ id, informe, grafo, programa }) => {
    panel.cerrar();
    de("repasar").setAttribute("aria-expanded", false);
    [volverA, abierto, conCharla] = [pantalla, { id, informe, grafo, programa }, false];
    escribir(de("titulo-informe"), programa);
    cargarInforme();
    ir("informe");
    document.title = programa;
  };
  alPulsar(de("ver-grafo"), () => {
    viendoGrafo = !viendoGrafo;
    de("ver-grafo").setAttribute("aria-pressed", viendoGrafo);
    escribir(de("ver-grafo"), viendoGrafo ? "Ver informe" : "Ver grafo");
    ponerPagina(viendoGrafo ? abierto.grafo ?? abierto.informe.replace("/informe/", "/grafo/") : abierto.informe);
  });
  for (const formato of ["sarif", "json", "csv"]) {
    alPulsar(de(`exportar-${formato}`), async () => {
      const { contenido, nombre: fichero, tipo } = await pedir(`exportar?${new URLSearchParams({ id: abierto.id, formato })}`);
      const url = URL.createObjectURL(new Blob([contenido], { type: tipo }));
      const enlace = crear("a", { href: url, download: fichero });
      enlace.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
  }
  alPulsar(de("repasar"), async () => {
    if (panel.abierto) return cerrarPanel();
    de("repasar").setAttribute("aria-expanded", true);
    conCharla = false;
    await verCharla();
    await panel.abrir(abierto.id);
  });
  const volver = () => {
    if (volverA === "inicio") return irAlInicio();
    ir("vivo");
    return latir();
  };
  alPulsar(de("ver-informe"), () => abrirInforme(vivo));
  alPulsar(de("volver"), volver);
  alPulsar(de("abrir-informe"), () => pedir("abrir", { id: abierto.id, que: "informe" }));
  alPulsar(de("abrir-carpeta"), () => pedir("abrir", { id: abierto.id, que: "carpeta" }));

  // ---- personalizar ----

  const mando = de("gustos"), sosiego = matchMedia("(prefers-reduced-motion: reduce)").matches;
  let porGuardar = {}, pausaGustos = 0, turnoGustos = 0, antesDeQuitar = null;

  /* Lo elegido, puesto en la ventana. */
  const vestir = () => {
    if (!dioses) return;
    const dios = dioses[mira];
    document.documentElement.dataset.colores = colores();
    document.documentElement.dataset.aspecto = gustos.aspecto ?? "ascii";
    ojo.poner({ dios: mira, colores: colores(), letras: gustos.letras, aspecto: gustos.aspecto ?? "ascii", kratos: gustos.kratos ?? "joven", cinematica: gustos.cinematica ?? "tormenta", tormenta: gustos.tormenta });
    son.poner(gustos);
    actualizarVoz();
    de("ojo").setAttribute("aria-label", gustos.aspecto === "render" ? `Retrato de ${dios.nombre}, renderizado en relieve y con un solo ojo vivo` : `Retrato de ${dios.nombre}, hecho de letras y con un solo ojo vivo`);
    escribir(de("quien"), dios.nombre);
    escribir(de("quien-habla"), dios.nombre);
    escribir(de("hablar"), `Hablar con ${dios.nombre}`);
    escribir(de("lema"), gustos.lema || dios.lema);
    firmar();
    mando.elements.lema.placeholder = dios.lema;
    if (gustos.aspecto === "render" && pantalla === "personalizar") pintarRetratos();
  };
  /* Al momento, y todavía sin guardar. */
  const probar = (cambios) => {
    Object.assign(gustos, cambios);
    Object.assign(porGuardar, cambios);
    if (cambios.dios in Dioses) mira = cambios.dios; // al azar lo echa a suertes el programa
    vestir();
    if (pantalla === "personalizar") escribirHalo("");
  };
  const guardar = async () => {
    clearTimeout(pausaGustos);
    const cambios = porGuardar;
    if (!Object.keys(cambios).length) return;
    porGuardar = {};
    const este = ++turnoGustos, queda = await pedir("gustos", cambios).catch((error) => {
      porGuardar = { ...cambios, ...porGuardar }; // irá con lo siguiente que se guarde
      throw error;
    });
    if (este !== turnoGustos) return; // ya se ha guardado algo más
    mira = queda.mira;
    gustos = { ...queda.gustos, ...porGuardar }; // y lo que se haya tocado mientras
    vestir();
  };

  /* El retrato, con cada tramo de su color. Va dibujado y no escrito: así mide siempre lo que su tarjeta, con cualquier zoom y letra. */
  const retratar = ({ letras, tintas }) => crear("svg", { class: "retrato", viewBox: `0 0 ${letras[0].length * 6} ${letras.length * 12}`, "aria-hidden": "true" }, ...letras.flatMap((fila, f) =>
    [...tintas[f].matchAll(/([^0])\1*/g)].map(({ 0: tramo, 1: tinta, index }) =>
      crear("text", { class: `t${tinta}`, x: index * 6, y: f * 12 + 9, textLength: tramo.length * 6 }, fila.slice(index, index + tramo.length)))));
  const pintarRetratos = () => {
    if (typeof Render === "undefined") return;
    const versionKratos = gustos.kratos === "joven" && Dioses.kratos_joven ? "kratos_joven" : "kratos";
    for (const lienzo of de("panteon").querySelectorAll("canvas.retrato-render")) {
      const cual = lienzo.dataset.dios === "kratos" ? versionKratos : lienzo.dataset.dios;
      if (lienzo.dataset.listo === cual) continue;
      const estilo = getComputedStyle(lienzo.parentElement);
      Render.retratar(lienzo, cual, Arte.tenir((nombre) => estilo.getPropertyValue(nombre)));
      lienzo.dataset.listo = cual;
    }
  };
  /* La clave de quien piensa fuera. Se monta aparte del formulario porque no es un gusto: se guarda en otro sitio y no vuelve a la página. */
  const llave = (() => {
    const suelto = { autocomplete: "off", spellcheck: "false", autocapitalize: "none" };
    const campo = (texto, control) => crear("label", { class: "campo" }, crear("span", null, texto), control);
    const clave = crear("input", { type: "password", maxlength: 500, ...suelto }), direccion = crear("input", { type: "text", maxlength: 300, placeholder: "https://api.groq.com/openai/v1", ...suelto });
    const guarda = crear("button", { type: "button" }, "Guardar y probar"), quita = crear("button", { type: "button" }, "Quitar la clave"), dice = crear("p", { role: "status" }), lista = crear("select");
    const cajaDireccion = campo("Dirección", direccion), cajaLista = campo("Modelos que puedes usar", lista);
    let voz = null, turno = 0; // de quién es la caja, y cuántas veces ha cambiado: lo que llegue tarde de otra no se enseña
    de("llave").append(cajaDireccion, campo("Tu clave", clave), crear("div", { class: "acciones" }, guarda, quita), dice, cajaLista);

    const contar = ({ puesta, donde }, falta) => {
      const sitio = donde && crear("a", { href: `https://${donde}` }, donde);
      if (puesta === "guardada") dice.replaceChildren("Tu clave está guardada en este equipo. Solo la puedes leer tú, y aquí no se vuelve a enseñar.");
      else if (puesta) dice.replaceChildren("Usa la clave que tienes puesta en el sistema. Si pegas otra, usará esa.");
      else if (sitio && falta) dice.replaceChildren("Falta tu clave. Se saca en ", sitio, ".");
      else if (sitio) dice.replaceChildren("Ya puedes usarla sin pegar ninguna clave. Si prefieres una, se saca en ", sitio, ".");
      else dice.replaceChildren("La clave solo hace falta si esa API la pide.");
      dice.classList.toggle("destacado", Boolean(sitio && falta));
    };
    const poner = (cual, datos, falta) => {
      de("llave").hidden = !datos;
      mando.elements.modelo.placeholder = datos?.modelo || (cual === "compat" ? "El nombre del modelo" : "El suyo de siempre");
      if (cual !== voz) { turno += 1; guarda.disabled = false; }
      if (!datos) { voz = null; clave.value = ""; return; }
      clave.placeholder = datos.puesta ? "••••••••" : "";
      quita.hidden = !datos.guardado;
      cajaDireccion.hidden = cual !== "compat";
      if (cual === voz) return;
      voz = cual;
      clave.value = "";
      direccion.value = datos.direccion;
      cajaLista.hidden = true;
      contar(datos, falta);
    };
    const fallar = (error) => { escribir(dice, error.message); dice.classList.add("destacado"); };
    const releer = () => { voces = null; return contarAdonde(); };
    alPulsar(guarda, async () => {
      const esta = voz, este = turno, sigue = () => este === turno;
      cajaLista.hidden = true;
      dice.classList.remove("destacado");
      escribir(dice, "Probando…");
      try {
        if (clave.value.trim() || esta === "compat") await pedir("llave", { voz: esta, clave: clave.value, direccion: direccion.value });
        if (sigue()) clave.value = "";
        await releer();
        const { modelos } = await pedir("modelos", { voz: esta });
        if (!sigue()) return;
        escribir(dice, esta === "compat" ? "Esa API contesta. Elige su modelo." : "La clave funciona.");
        lista.replaceChildren(crear("option", { value: "" }, "Elige uno, o deja el de siempre"), ...modelos.map((m) => crear("option", { value: m }, m)));
        cajaLista.hidden = !modelos.length;
      } catch (error) {
        if (sigue()) fallar(error);
      }
    });
    alPulsar(quita, async () => {
      const este = turno;
      try {
        await pedir("llave", { voz, quitar: true });
        await releer();
      } catch (error) {
        if (este === turno) fallar(error);
        return;
      }
      if (este !== turno) return;
      const { llave: queda = {}, falta } = voces?.[voz] ?? {};
      cajaLista.hidden = true;
      clave.value = "";
      direccion.value = queda.direccion ?? "";
      contar(queda, falta);
      clave.focus(); // el botón que se acaba de pulsar ya no está
    });
    lista.addEventListener("change", () => {
      mando.elements.modelo.value = lista.value;
      mando.elements.modelo.dispatchEvent(new Event("input", { bubbles: true }));
    });
    for (const control of [clave, direccion]) control.addEventListener("keydown", (suceso) => { // Intro guarda la clave: no lanza la intro del programa
      if (suceso.key !== "Enter") return;
      suceso.preventDefault();
      guarda.click();
    });
    return { poner };
  })();

  const muestra = () => crear("i", { class: "muestra", "aria-hidden": "true" });
  const llenarPanteon = () => {
    if (de("panteon").children.length > 1 || !dioses) return;
    const todos = Object.entries(dioses);
    de("panteon").append(...todos.map(([clave, d]) => crear("label", { class: "mira dios", title: d.titulo, "data-colores": clave }, retratar(d), clave in Dioses && crear("canvas", { class: "retrato-render", "data-dios": clave, "aria-hidden": "true" }), crear("input", { type: "radio", name: "dios", value: clave }), crear("b", null, d.nombre))));
    de("paletas").append(...[["suyos", { nombre: "Los suyos" }], ...todos.filter(([clave]) => clave in Dioses)].map(([clave, d]) =>
      crear("label", { "data-colores": clave !== "suyos" && clave }, crear("input", { type: "radio", name: "colores", value: clave }), crear("span", null, d.nombre, muestra()))));
  };
  const rellenar = () => {
    for (const [campo, valor] of Object.entries(gustos)) {
      const control = mando.elements[campo];
      if (typeof valor === "boolean") control.checked = valor; else control.value = valor;
    }
    repasar();
  };
  /* Lo que depende de otra cosa del formulario. */
  const repasar = () => {
    const { volumen, silencio } = mando.elements;
    volumen.style.setProperty("--lleno", `${volumen.value}%`);
    volumen.setAttribute("aria-valuetext", `${volumen.value} %`);
    for (const campo of ["musica", "truenos", "avisos", "volumen"]) mando.elements[campo].disabled = silencio.checked;
    const enRender = gustos.aspecto === "render";
    de("letras-caja").toggleAttribute("data-apagado", enRender);
    for (const radio of mando.elements.letras) radio.disabled = enRender;
    de("kratos-caja").hidden = mira !== "kratos";
    de("modelo-caja").hidden = ["nada", "reglas"].includes(gustos.voz);
    contarAdonde();
  };
  const personalizar = () => {
    if (!dioses || pantalla === "personalizar") return;
    if (pantalla !== "informe") volverA = pantalla;
    llenarPanteon();
    rellenar();
    ir("personalizar");
    if (gustos.aspecto === "render") pintarRetratos();
    escribirHalo("");
    document.title = nombre;
  };
  const guardarYa = () => guardar().catch(averia);

  mando.addEventListener("input", ({ target }) => {
    const { name, type, value } = target;
    if (!name) return; // la clave va por su lado
    averia();
    escribir(de("como-venia"), "Dejarlo todo como venía");
    probar({ [name]: type === "checkbox" ? target.checked : type === "range" ? Number(value) : value, ...(name === "voz" && { modelo: "" }) });
    if (name === "voz") mando.elements.modelo.value = ""; // el de una no vale para otra
    repasar();
    clearTimeout(pausaGustos);
    pausaGustos = setTimeout(guardarYa, ["text", "range"].includes(type) ? 400 : 0);
  });
  mando.addEventListener("change", ({ target }) => { // para oír lo que se acaba de tocar
    if (target.name === "volumen" || (["truenos", "avisos"].includes(target.name) && target.checked)) son.tronar();
  });
  mando.addEventListener("submit", (suceso) => {
    suceso.preventDefault();
    guardarYa().then(presentar);
  });
  de("como-venia").addEventListener("click", () => {
    const deshacer = antesDeQuitar !== null && de("como-venia").textContent === "Deshacer", ahora = { ...gustos };
    probar(deshacer ? antesDeQuitar : comoVenia);
    antesDeQuitar = deshacer ? null : ahora;
    rellenar();
    escribir(de("como-venia"), deshacer ? "Dejarlo todo como venía" : "Deshacer");
    guardarYa();
  });
  const dejar = async () => {
    const error = await guardar().then(() => null, (e) => e);
    await volver();
    if (error) averia(error);
  };
  alPulsar(de("dejar-de-personalizar"), dejar);
  de("ir-a-personalizar").addEventListener("click", personalizar);
  addEventListener("keydown", ({ key, ctrlKey }) => {
    if (ctrlKey && key === ",") personalizar();
    if (key === "Escape" && pantalla === "personalizar" && !("entrada" in document.body.dataset)) dejar().catch(averia);
  });
  de("ir-a-personalizar").hidden = !dioses;
  de("sin-intro").hidden = !sosiego;
  de("ver-intro").hidden = mando.elements.intro.closest("fieldset").hidden = sosiego;

  vestir();
  repasarCasillas();
  escribirHalo();
  objetivo.focus({ preventScroll: true });
  if (seAbre && gustos.intro && !sosiego) presentar(); else document.body.dataset.lista = "";
  cargarInicio().catch(averia).then(latir);
});
