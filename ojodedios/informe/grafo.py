"""El grafo de un escaneo: qué cuelga de qué, y por dónde se llega a cada fallo. Una sola página, vestida como el informe."""

from __future__ import annotations

import json
from collections import deque
from pathlib import Path

from .. import gustos, marcas
from ..modelo import Estado, escribir_privado, limpiar
from ..prioridad import host_de
from .marcado import Seguro, h
from .pagina import documento

_PESO_SEV = {"critica": 4, "alta": 3, "media": 2, "baja": 1, "info": 0}


def datos_grafo(estado: Estado, carpeta: Path | None = None) -> dict:
    """Construye nodos (programa, subdominios, IPs, puertos, webs, hallazgos) y aristas."""
    if carpeta:
        estado, _ = marcas.sin_falsos(estado, marcas.leer(carpeta))
    nodos: dict[str, dict] = {}
    aristas: list[dict] = []
    vistas: set[tuple[str, str, str]] = set()
    colgados: set[str] = set()

    def nodo(id_: str, tipo: str, etiqueta: str, detalle: str = "", severidad: str = "") -> str:
        if id_ not in nodos:
            nodos[id_] = {"id": id_, "tipo": tipo, "etiqueta": limpiar(etiqueta, 200), "detalle": limpiar(detalle, 300), "severidad": severidad}
        elif severidad and _PESO_SEV.get(severidad, 0) > _PESO_SEV.get(nodos[id_]["severidad"], 0):
            nodos[id_]["severidad"] = severidad
        return id_

    def arista(a: str, b: str, tipo: str) -> None:
        clave = (a, b, tipo)
        if a != b and clave not in vistas:
            vistas.add(clave)
            colgados.add(b)
            aristas.append({"de": a, "a": b, "tipo": tipo})

    raiz = nodo("prog", "programa", estado.programa or "Objetivo", f"{len(estado.subdominios)} subdominios, {len(estado.webs)} sitios, {len(estado.hallazgos)} hallazgos")

    for sub, info in sorted(estado.subdominios.items()):
        id_sub = nodo(f"sub:{sub}", "host", sub)
        arista(raiz, id_sub, "alcance")
        for ip in info.get("ips", ()) if isinstance(info, dict) else ():
            id_ip = nodo(f"ip:{ip}", "ip", ip)
            arista(id_sub, id_ip, "resuelve")

    for ip, info in sorted(estado.ips.items()):
        id_ip = nodo(f"ip:{ip}", "ip", ip)
        if id_ip not in colgados:
            arista(raiz, id_ip, "alcance")
        for puerto, pinfo in sorted((info.get("puertos") or {}).items(), key=lambda x: str(x[0])):
            serv = pinfo.get("servicio", "") if isinstance(pinfo, dict) else ""
            ver = pinfo.get("version", "") if isinstance(pinfo, dict) else ""
            id_p = nodo(f"p:{ip}:{puerto}", "puerto", f":{puerto} {serv}".strip(), f"{ip}:{puerto} {serv} {ver}".strip())
            arista(id_ip, id_p, "expone")

    for url, w in sorted(estado.webs.items()):
        host = (w.get("host") if isinstance(w, dict) else "") or (host_de(url) or url)
        tecs = ", ".join(t.get("nombre", str(t)) if isinstance(t, dict) else str(t) for t in (w.get("tecnologias", ()) if isinstance(w, dict) else ()))
        id_w = nodo(f"web:{url}", "web", url.removeprefix("https://").removeprefix("http://"), f"{url}" + (f" · {tecs}" if tecs else ""))
        if f"sub:{host}" in nodos:
            arista(f"sub:{host}", id_w, "sirve")
        elif f"ip:{host}" in nodos:
            arista(f"ip:{host}", id_w, "sirve")
        else:
            arista(raiz, id_w, "sirve")

    for h in estado.ordenados():
        cve = next((r for r in h.referencias if str(r).upper().startswith("CVE-")), "")
        etiqueta = f"{cve} " if cve else ""
        id_h = nodo(f"h:{h.id}", "hallazgo", f"{etiqueta}{h.titulo}", h.url, h.severidad)
        destino = f"web:{h.activo}" if f"web:{h.activo}" in nodos else ""
        if not destino:
            host = host_de(h.activo) or host_de(h.url) or ""
            for cand in (f"sub:{host}", f"ip:{host}", raiz):
                if cand in nodos:
                    destino = cand
                    break
        arista(destino or raiz, id_h, "falla")

    camino = _ruta_critica(raiz, nodos, aristas)
    return {"programa": estado.programa, "nodos": list(nodos.values()), "aristas": aristas, "ruta_critica": camino}


def _ruta_critica(raiz: str, nodos: dict[str, dict], aristas: list[dict]) -> list[str]:
    """Camino más corto desde la raíz hasta el hallazgo más grave."""
    objetivos = [nid for nid, n in nodos.items() if n["tipo"] == "hallazgo" and n["severidad"] in ("critica", "alta")]
    if not objetivos:
        return []
    objetivo = max(objetivos, key=lambda nid: _PESO_SEV.get(nodos[nid]["severidad"], 0))
    adj: dict[str, list[str]] = {}
    for a in aristas:
        adj.setdefault(a["de"], []).append(a["a"])
    cola: deque[list[str]] = deque([[raiz]])
    visitados = {raiz}
    while cola:
        camino = cola.popleft()
        actual = camino[-1]
        if actual == objetivo:
            return camino
        for sig in adj.get(actual, ()):
            if sig not in visitados:
                visitados.add(sig)
                cola.append([*camino, sig])
    return []


def renderizar_html(estado: Estado, carpeta: Path | None = None) -> str:
    """La página entera. Los nombres y los títulos los pone el objetivo: van como datos, y sin un solo «<» que pueda cortarlos."""
    datos = Seguro(json.dumps(datos_grafo(estado, carpeta), ensure_ascii=False).replace("<", "\\u003c"))
    dibujo = h("main", h("svg", id="lienzo", tabindex="0", role="img", aria_label="Grafo del escaneo. Se recorre con las flechas y se acerca con más y menos"))
    lado = h("aside", h("h1", estado.programa or "Objetivo"),
             h("div", h("label", "Buscar", for_="buscar"), h("input", id="buscar", type="search", autocomplete="off", placeholder="Nombre, IP, puerto o fallo"), h("small", id="cuantos", role="status")),
             h("label", h("input", id="solo-fallos", type="checkbox", autocomplete="off"), "Solo lo que lleva a un fallo"),
             h("div", h("button", "Resaltar ruta crítica", id="ruta", type="button", aria_pressed="false", hidden=True), h("button", "Ver entero", id="entero", type="button"),
               h("button", "+", id="mas", type="button", aria_label="Acercar"), h("button", "−", id="menos", type="button", aria_label="Alejar"), class_="botones"),
             h("ul", id="leyenda"), h("section", id="detalle", aria_live="polite"))
    return documento(f"{estado.programa}: grafo de Eye of God", "grafo", gustos.cargar().paleta, dibujo, lado, h("script", datos, id="datos", type="application/json"))


def guardar(estado: Estado, destino: Path, carpeta: Path | None = None) -> Path:
    escribir_privado(destino, renderizar_html(estado, carpeta))
    return destino
