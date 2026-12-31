"use strict";
/* Lo que se hace con un escaneo ya hecho, al lado de su informe: repasar los fallos, ver qué ha cambiado, apuntar sus nombres y vigilarlo. */
const Panel = (() => {
  const MARCAS = { "": "Sin mirar", reportado: "Reportado", falso: "Falso" };
  const LARGO = 2000, UN_RATO = 1500; // letras de una nota; ms que un botón dice lo que ha hecho
  const y = new Intl.ListFormat("es");

  const montar = ({ de, crear, escribir, pedir, averia, alPulsar, gravedad, alIr }) => {
    const caja = de("panel"), apartado = de("apartado"), fichas = [...caja.querySelectorAll("[role=tab]")];
    let cual = "", vez = 0, tocado = false, turno = Promise.resolve(); // de qué escaneo, qué se ha pedido lo último, si el informe se ha quedado viejo y lo que falta por guardar

    const ver = (orden, mas) => pedir(`${orden}?${new URLSearchParams({ id: cual, ...mas })}`);
    const parrafo = (texto, clase) => crear("p", { class: clase }, texto);
    const lista = (cosas) => crear("ul", null, ...cosas.map((cosa) => crear("li", null, crear("code", null, cosa))));
    const boton = (texto, hacer, clase) => {
      const nuevo = crear("button", { type: "button", class: clase }, texto);
      alPulsar(nuevo, () => hacer(nuevo));
      return nuevo;
    };
    const opcion = (atributos, texto) => crear("label", null, crear("input", { type: "radio", ...atributos }), crear("span", null, texto));
    /* Se copia lo que se ve. Si no se puede, queda seleccionado. */
    const copiar = (hoja) => (pulsado) => {
      const antes = pulsado.dataset.antes ??= pulsado.textContent;
      getSelection().selectAllChildren(hoja);
      escribir(pulsado, document.execCommand("copy") ? "Copiado" : "Seleccionado");
      setTimeout(() => escribir(pulsado, antes), UN_RATO);
    };
    /* Se ve lo último que se ha pedido. Si algo falla, se queda lo que había. */
    const mostrar = async (traer) => {
      const esta = ++vez, partes = await traer();
      if (esta === vez) apartado.replaceChildren(...partes.filter(Boolean));
    };

    // ---- los fallos ----

    const titular = (f) => [gravedad(f.severidad), crear("b", null, f.titulo), crear("code", null, f.donde)];
    const contar = (todos) => {
      const hay = Object.groupBy(todos, (f) => f.estado), n = (estado) => hay[estado]?.length ?? 0;
      const partes = [n("") && `${n("")} por mirar`, n("reportado") && `${n("reportado")} ${n("reportado") > 1 ? "reportados" : "reportado"}`, n("falso") && `${n("falso")} ${n("falso") > 1 ? "falsos" : "falso"}`];
      return `${y.format(partes.filter(Boolean))}.`;
    };
    const sobre = (f) => [`${f.confianza}.`, f.nuevo && "No salía en el escaneo anterior.", f.paga && `${f.paga}. ${f.porque}`, `Su número es ${f.corto}.`].filter(Boolean).join(" ");
    const aQuien = (a) => a ? `Este sitio pide que se le avise en ${y.format(a.contacto)}.${a.reglas ? ` Sus reglas: ${a.reglas}` : ""}` : "";
    const deRepasar = (f, alMarcar) => {
      const marca = crear("small", null, f.estado && MARCAS[f.estado]), nota = crear("input", { type: "text", maxlength: LARGO, value: f.nota }), hoja = crear("pre", { hidden: true, tabindex: "0" }), avisar = parrafo("", "avisar");
      const estados = crear("fieldset", { class: "opciones tres" }, crear("legend", { class: "oculto" }, "¿Qué has hecho con él?"),
        ...Object.entries(MARCAS).map(([valor, dice]) => opcion({ name: `marca-${f.id}`, value: valor, checked: valor === f.estado }, dice)));
      const reportar = (idioma) => async (pulsado) => {
        const hecho = await ver("reporte", { fallo: f.id, idioma });
        escribir(hoja, hecho.texto);
        escribir(avisar, aQuien(hecho.avisar));
        hoja.hidden = false;
        copiar(hoja)(pulsado);
      };
      const fila = crear("li", { "data-estado": f.estado }, crear("details", null, crear("summary", null, ...titular(f), marca), parrafo(sobre(f)), estados, crear("label", { class: "campo" }, crear("span", null, "Tu nota"), nota),
        crear("div", { class: "acciones reportar" }, boton("Copiar el reporte", reportar("es")), boton("Copiarlo en inglés", reportar("en")), boton("Verlo en el informe", () => alIr(f.id), "ir")), avisar, hoja));
      fila.addEventListener("change", () => { // de uno en uno y siempre con todo: al salir de la nota para pulsar una marca llegan dos seguidos
        const de_este = cual;
        turno = turno.then(async () => {
          Object.assign(f, await pedir("marcar", { id: de_este, fallo: f.id, estado: estados.querySelector(":checked").value, nota: nota.value }));
          if (de_este === cual) tocado = true;
          fila.dataset.estado = f.estado;
          escribir(marca, f.estado && MARCAS[f.estado]);
          alMarcar();
        }).catch(averia);
      });
      return fila;
    };
    const fallos = async () => {
      const { fallos: todos, faltan } = await ver("fallos");
      if (!todos.length) return [parrafo("Este escaneo no encontró ningún fallo.")];
      const cuenta = parrafo(contar(todos));
      const texto = crear("input", { type: "search", placeholder: "Filtrar por título, URL o nota", "aria-label": "Filtrar hallazgos", autocomplete: "off" });
      const sevs = crear("select", { "aria-label": "Filtrar por gravedad" },
        crear("option", { value: "" }, "Todas las gravedades"),
        ...[["critica", "Crítica"], ["alta", "Alta"], ["media", "Media"], ["baja", "Baja"], ["info", "Info"]].map(([v, t]) => crear("option", { value: v }, t)));
      const est = crear("select", { "aria-label": "Filtrar por estado" },
        crear("option", { value: "todos" }, "Todos los estados"),
        ...Object.entries(MARCAS).map(([v, t]) => crear("option", { value: v }, t)));
      const soloNuevos = crear("input", { type: "checkbox" });
      let filas = [];
      const aplicar = () => {
        const q = texto.value.trim().toLowerCase(), s = sevs.value, e = est.value, nuevos = soloNuevos.checked;
        const visibles = [];
        for (const item of filas) {
          const f = item.f;
          const ok = (!q || `${f.titulo} ${f.donde} ${f.nota} ${f.corto}`.toLowerCase().includes(q))
            && (!s || f.severidad === s)
            && (e === "todos" || f.estado === e)
            && (!nuevos || Boolean(f.nuevo));
          item.nodo.hidden = !ok;
          if (ok) visibles.push(f);
        }
        if (visibles.length === todos.length) escribir(cuenta, contar(todos));
        else if (!visibles.length) escribir(cuenta, "Ningún hallazgo coincide con el filtro.");
        else escribir(cuenta, `Mostrando ${visibles.length} de ${todos.length}. ${contar(visibles)}`);
      };
      filas = todos.map((f) => ({ f, nodo: deRepasar(f, aplicar) }));
      for (const control of [texto, sevs, est, soloNuevos]) control.addEventListener("input", aplicar);
      const barra = crear("div", { class: "filtros" }, texto, sevs, est, crear("label", { class: "filtro-check" }, soloNuevos, crear("span", null, "Solo nuevos")));
      return [barra, cuenta, crear("ul", { class: "fallos" }, ...filas.map((item) => item.nodo)), faltan > 0 && parrafo(`Aquí no caben todos: en el informe hay ${faltan} más.`)];
    };

    // ---- qué ha cambiado ----

    const cambios = async (con) => {
      const c = await ver("comparar", con && { con });
      if (!c.otros.length) return [parrafo("No hay otro escaneo de este programa. Repítelo otro día y aquí verás qué ha cambiado.")];
      const elegir = crear("select", null, !c.con && crear("option", { value: "" }, "Elige uno"), ...c.otros.map((o) => crear("option", { value: o.id, selected: o.id === c.con }, o.cuando)));
      elegir.addEventListener("change", () => { if (elegir.value) mostrar(() => cambios(elegir.value)).catch(averia); });
      return [crear("label", { class: "campo" }, crear("span", null, "Comparado con el de"), elegir), parrafo(c.entre),
        ...c.grupos.flatMap((g) => [crear("h3", null, g.titulo), crear("ul", { class: "fallos" }, ...g.fallos.map((f) => crear("li", null, ...titular(f))))]),
        ...c.listas.flatMap((l) => [crear("h3", null, l.titulo), lista(l.cosas), l.mas > 0 && parrafo(`Y ${l.mas} más.`)]), c.siguen && parrafo(c.siguen)];
    };

    // ---- los nombres ----

    const pintarNombres = ({ fichero, faltan, puestas, chocan, ordenes }) => {
      if (![faltan, puestas, chocan].some((x) => x.length)) return [parrafo("Este escaneo no ha encontrado nombres que tu equipo no conozca.")];
      const mandar = (orden) => () => mostrar(async () => pintarNombres(await pedir(orden, { id: cual }))), hoja = crear("pre", { tabindex: "0" }, ordenes.join("\n"));
      return [parrafo(`Solo los conoce este escaneo. Apuntados en ${fichero}, tu navegador y tus herramientas sabrán abrirlos.`),
        ...(faltan.length ? [crear("h3", null, "Sin apuntar"), lista(faltan), crear("div", { class: "acciones" }, boton("Añadirlos", mandar("apuntar"), "principal")), parrafo("Tu sistema te pedirá la contraseña. También puedes hacerlo tú en una terminal:"), hoja, boton("Copiar", copiar(hoja))] : []),
        ...(puestas.length ? [crear("h3", null, "Apuntados"), lista(puestas), crear("div", { class: "acciones" }, boton("Quitarlos", mandar("borrar-nombres"), "quitar"))] : []),
        ...(chocan.length ? [crear("h3", null, "Ya llevan a otro sitio"), lista(chocan.map((c) => `${c.nombre} → ${c.ip}`)), parrafo("Esos los pusiste tú, así que no los toco.")] : [])];
    };

    // ---- vigilar ----

    const pintarVigilar = ({ cada, ahora, impide }) => {
      if (impide && !ahora) return [parrafo(impide, "destacado")];
      const cuanto = crear("fieldset", { class: "opciones dos" }, crear("legend", null, "¿Cada cuánto?"), ...Object.entries(cada).map(([valor, dice]) => opcion({ name: "cada", value: valor, checked: valor === (ahora?.cada ?? "1d") }, dice[0].toUpperCase() + dice.slice(1))));
      const mandar = (que) => () => mostrar(async () => pintarVigilar(await pedir("vigilar", { id: cual, cada: que() })));
      return [parrafo("Repite este escaneo él solo y te avisa si sale algo nuevo. Si el equipo estaba apagado, lo hace al encenderlo."),
        ahora && parrafo(`Se repite ${ahora.cuando}.${ahora.proximo ? ` El próximo, ${ahora.proximo}.` : ""}`, "destacado"), ahora?.fallo && parrafo(ahora.fallo, "fallo"), cuanto,
        crear("div", { class: "acciones" }, boton(ahora ? "Cambiarlo" : "Vigilarlo", mandar(() => cuanto.querySelector(":checked").value), "principal"), ahora && boton("Dejar de vigilarlo", mandar(() => ""), "quitar"))];
    };

    // ---- las fichas ----

    const APARTADOS = { fallos, cambios: () => cambios(), nombres: async () => pintarNombres(await ver("nombres")), vigilar: async () => pintarVigilar(await ver("vigilado")) };
    const elegir = (ficha) => {
      for (const otra of fichas) {
        otra.setAttribute("aria-selected", otra === ficha);
        otra.tabIndex = otra === ficha ? 0 : -1;
      }
      apartado.setAttribute("aria-labelledby", ficha.id);
      apartado.replaceChildren();
      apartado.scrollTop = 0;
      return mostrar(APARTADOS[ficha.dataset.cual]).catch(averia);
    };
    for (const ficha of fichas) {
      ficha.addEventListener("click", () => { averia(); elegir(ficha); });
      ficha.addEventListener("keydown", (suceso) => {
        const paso = { ArrowRight: 1, ArrowLeft: -1 }[suceso.key];
        if (!paso) return;
        suceso.preventDefault();
        const otra = fichas.at((fichas.indexOf(ficha) + paso) % fichas.length);
        otra.focus();
        otra.click();
      });
    }

    return {
      get abierto() { return !caja.hidden; },
      abrir(id) {
        [cual, tocado, caja.hidden] = [id, false, false];
        return elegir(fichas[0]);
      },
      /* Dice si se ha marcado algo, que el informe aún no enseña. */
      async cerrar() {
        vez++;
        caja.hidden = true;
        apartado.replaceChildren();
        await turno;
        return tocado;
      },
    };
  };

  return { montar };
})();
