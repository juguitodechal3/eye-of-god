
"use strict";
(() => {
  const buscar = (selector, raiz = document) => [...raiz.querySelectorAll(selector)];
  const plano = (texto) => texto.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();
  const textos = new WeakMap();
  const textoDe = (elemento) => {
    if (!textos.has(elemento)) textos.set(elemento, plano(elemento.textContent));
    return textos.get(elemento);
  };
  document.documentElement.classList.add("con-script");

  // Hallazgos: texto, severidad y novedad a la vez.
  const lista = document.getElementById("lista-hallazgos");
  if (lista) {
    const caja = document.getElementById("buscar");
    const nuevos = document.getElementById("solo-nuevos");
    const casillas = buscar("#hallazgos fieldset input");
    const filtrar = () => {
      const texto = plano(caja.value.trim());
      const severidades = new Set(casillas.filter((c) => c.checked).map((c) => c.value));
      let visibles = 0;
      for (const hallazgo of lista.children) {
        const ver = severidades.has(hallazgo.dataset.sev) && (!nuevos?.checked || "nuevo" in hallazgo.dataset) && textoDe(hallazgo).includes(texto);
        hallazgo.hidden = !ver;
        visibles += ver;
      }
      document.getElementById("sin-coincidencias").hidden = visibles > 0;
    };
    for (const control of [caja, nuevos, ...casillas]) control?.addEventListener("input", filtrar);
  }

  // El programa pide un fallo por su nombre, detrás de la almohadilla: se abre y se ve, aunque un filtro lo escondiera.
  const ensenar = () => {
    const cual = document.getElementById(location.hash.slice(1));
    if (cual?.localName !== "details") return;
    [cual.hidden, cual.open] = [false, true];
    cual.scrollIntoView();
  };
  addEventListener("hashchange", ensenar);
  ensenar();

  // Tablas: filtro y orden.
  for (const caja of buscar("[data-filtra]")) {
    const filas = document.getElementById(caja.dataset.filtra).tBodies[0].rows;
    caja.addEventListener("input", () => {
      const texto = plano(caja.value.trim());
      for (const fila of filas) fila.hidden = !textoDe(fila).includes(texto);
    });
  }
  const comparar = new Intl.Collator("es", { numeric: true }).compare;
  for (const boton of buscar("th button")) {
    boton.addEventListener("click", () => {
      const cabecera = boton.parentElement;
      const cuerpo = cabecera.closest("table").tBodies[0];
      const signo = cabecera.getAttribute("aria-sort") === "ascending" ? -1 : 1;
      const valor = (fila) => fila.cells[cabecera.cellIndex].querySelector("[data-orden]")?.dataset.orden ?? fila.cells[cabecera.cellIndex].textContent;
      cuerpo.append(...[...cuerpo.rows].sort((a, b) => signo * comparar(valor(a), valor(b))));
      for (const otra of cabecera.parentElement.cells) otra.removeAttribute("aria-sort");
      cabecera.setAttribute("aria-sort", signo > 0 ? "ascending" : "descending");
    });
  }

  // Copiar órdenes con «execCommand»: el portapapeles moderno está vetado dentro de la ventana. Si tampoco se puede, quedan seleccionadas.
  for (const boton of buscar(".copiar")) {
    boton.addEventListener("click", () => {
      getSelection().selectAllChildren(boton.previousElementSibling);
      boton.textContent = document.execCommand("copy") ? "Copiado" : "Seleccionado";
      setTimeout(() => { boton.textContent = "Copiar"; }, 1500);
    });
  }
})();
