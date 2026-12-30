"use strict";
/* La charla con el dios: le pregunta, enseña lo que va diciendo y lo corta si se le pide. Lo que dice entra siempre como texto. */
const Charla = (() => {
  const CADA = 250; // ms entre miradas mientras habla

  const montar = ({ de, crear, escribir, pedir, averia, alHablar }) => {
    const caja = de("charla"), lista = de("dicho"), campo = de("pregunta");
    let cual = "", vistos = [], reloj = 0, vez = 0; // de qué escaneo se habla y lo que ya está pintado

    // Párrafos, listas, `órdenes` y **lo importante**: lo que sabe escribir una IA, y sin nada de HTML.
    const conFormato = (texto) => texto.split(/(`[^`]+`|\*\*[^*]+\*\*)/).map((trozo, i) => (i % 2 ? crear(trozo[0] === "`" ? "code" : "b", null, trozo.replace(/^(`|\*\*)|(`|\*\*)$/g, "")) : trozo));
    const componer = (texto) => {
      const partes = [];
      let abierta = null, bloque = null; // el párrafo o la lista que sigue creciendo, y lo que va entre ```
      for (const linea of texto.split("\n")) {
        if (/^\s*```/.test(linea)) {
          if (!bloque) partes.push(bloque = crear("pre"));
          else bloque = null;
          abierta = null;
        } else if (bloque) bloque.append(`${bloque.textContent && "\n"}${linea}`);
        else if (!linea.trim()) abierta = null;
        else {
          const [, marca, punto] = /^\s*([-*•]|\d+[.)])\s+(.*)$/.exec(linea) ?? [], clase = !marca ? "p" : /\d/.test(marca) ? "ol" : "ul";
          if (abierta?.localName !== clase) partes.push(abierta = crear(clase));
          else if (!marca) abierta.append(crear("br"));
          abierta.append(...(marca ? [crear("li", null, ...conFormato(punto))] : conFormato(linea.replace(/^#+\s+/, ""))));
        }
      }
      return partes;
    };

    const pintar = ({ turnos, piensa }) => {
      const nuevos = turnos.length > vistos.length;
      turnos.forEach((turno, i) => {
        const ultimo = i === turnos.length - 1, texto = JSON.stringify([turno, piensa && ultimo]);
        if (vistos[i]?.texto === texto) return;
        if (!vistos[i]) {
          vistos[i] = { dice: crear("li", { class: "dice" }) };
          lista.append(...(turno.pregunta ? [crear("li", { class: "tuya" }, turno.pregunta)] : []), vistos[i].dice);
        }
        const nada = !turno.dicho && !turno.error && crear("p", { class: "espera" }, piensa && ultimo ? "Déjame pensar" : "Se ha callado.");
        vistos[i].texto = texto;
        vistos[i].dice.replaceChildren(...componer(turno.dicho), ...(turno.error ? [crear("p", { class: "fallo" }, turno.error)] : []), ...(nada ? [nada] : []));
      });
      lista.hidden = !turnos.length;
      caja.toggleAttribute("data-dice", turnos.length > 0);
      caja.setAttribute("aria-busy", piensa);
      de("callar").hidden = !piensa;
      de("mandar").hidden = piensa;
      if (turnos.length) escribir(de("quien-habla"), turnos.at(-1).quien);
      if (nuevos) { // se lee desde el principio, sin que el texto se mueva solo
        const { dice } = vistos.at(-1), desde = dice.previousElementSibling?.matches(".tuya") ? dice.previousElementSibling : dice;
        lista.scrollTop = desde.offsetTop - lista.offsetTop;
      }
      alHablar(piensa, turnos.at(-1)?.dicho ?? "");
    };
    const mirar = async () => {
      clearTimeout(reloj);
      const esta = ++vez;
      const ahora = await pedir(`dicho?id=${encodeURIComponent(cual)}`);
      if (esta !== vez) return; // ya se ha vuelto a mirar, o se habla de otro
      pintar(ahora);
      if (ahora.piensa) reloj = setTimeout(() => mirar().catch(averia), CADA);
    };
    const preguntar = async (pregunta) => {
      await pedir("preguntar", { id: cual, pregunta });
      return mirar();
    };

    de("preguntar").addEventListener("submit", (suceso) => {
      suceso.preventDefault();
      const pregunta = campo.value.trim();
      if (!pregunta) return;
      averia();
      preguntar(pregunta).then(() => { campo.value = ""; }).catch(averia);
    });
    de("callar").addEventListener("click", () => pedir("callar", {}).then(mirar).catch(averia));

    return {
      /* De qué escaneo se habla ahora. Lo hablado de los demás sigue ahí si se vuelve. */
      async sobre(id) {
        if (id === cual) return;
        [cual, vistos] = [id, []];
        lista.replaceChildren();
        await mirar();
      },
      /* Que cuente lo que ha visto, si no ha dicho nada todavía. */
      async contar() {
        if (!vistos.length) await preguntar("");
      },
    };
  };

  return { montar };
})();
