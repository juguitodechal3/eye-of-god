"""Grafo de ataque interactivo en HTML autocontenido (SVG + JS puro, sin dependencias externas)."""

from __future__ import annotations

import html
import json
from collections import deque
from pathlib import Path

from .. import marcas
from ..modelo import Estado, escribir_privado, limpiar
from ..prioridad import host_de

_PESO_SEV = {"critica": 4, "alta": 3, "media": 2, "baja": 1, "info": 0}


def datos_grafo(estado: Estado, carpeta: Path | None = None) -> dict:
    """Construye nodos (programa, subdominios, IPs, puertos, webs, hallazgos) y aristas."""
    if carpeta:
        estado, _ = marcas.sin_falsos(estado, marcas.leer(carpeta))
    nodos: dict[str, dict] = {}
    aristas: list[dict] = []
    vistas: set[tuple[str, str, str]] = set()

    def nodo(id_: str, tipo: str, etiqueta: str, detalle: str = "", severidad: str = "") -> str:
        if id_ not in nodos:
            nodos[id_] = {"id": id_, "tipo": tipo, "etiqueta": limpiar(etiqueta, 48), "detalle": limpiar(detalle, 300), "severidad": severidad}
        elif severidad and _PESO_SEV.get(severidad, 0) > _PESO_SEV.get(nodos[id_]["severidad"], 0):
            nodos[id_]["severidad"] = severidad
        return id_

    def arista(a: str, b: str, tipo: str) -> None:
        clave = (a, b, tipo)
        if a != b and clave not in vistas:
            vistas.add(clave)
            aristas.append({"de": a, "a": b, "tipo": tipo})

    raiz = nodo("prog", "programa", estado.programa or "Objetivo", f"{len(estado.subdominios)} subdominios, {len(estado.webs)} sitios, {len(estado.hallazgos)} hallazgos")

    for sub, info in sorted(estado.subdominios.items()):
        id_sub = nodo(f"sub:{sub}", "host", sub, f"Subdominio {sub}")
        arista(raiz, id_sub, "alcance")
        for ip in info.get("ips", ()) if isinstance(info, dict) else ():
            id_ip = nodo(f"ip:{ip}", "ip", ip, f"IP {ip}")
            arista(id_sub, id_ip, "resuelve")

    for ip, info in sorted(estado.ips.items()):
        id_ip = nodo(f"ip:{ip}", "ip", ip, f"Equipo {ip}")
        if not any(a["a"] == id_ip for a in aristas):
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
        id_h = nodo(f"h:{h.id}", "hallazgo", f"{etiqueta}{h.titulo}"[:44], f"[{h.severidad}] {h.titulo}" + (f" · {h.url}" if h.url else ""), h.severidad)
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
    """Devuelve un HTML autocontenido con grafo de ataque interactivo."""
    datos = datos_grafo(estado, carpeta)
    titulo = html.escape(f"Grafo de ataque — {datos['programa'] or 'Eye of God'}")
    carga = json.dumps(datos, ensure_ascii=False).replace("</", "<\\/")
    return f"""<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{titulo}</title>
<style>
:root {{ --fondo:#05070d; --papel:#0c101a; --linea:#1e2738; --tinta:#e8e4dc; --suave:#98a2b3; --oro:#ffc400; --iris:#43e8d8; --critica:#ff3d8b; --alta:#ff7a00; --media:#ffc400; --baja:#43e8d8; --info:#7a8aa0; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--fondo); color:var(--tinta); font:13px/1.4 system-ui,-apple-system,sans-serif; display:grid; grid-template-columns:1fr 300px; height:100vh; overflow:hidden; }}
#lienzo {{ width:100%; height:100%; background:radial-gradient(circle at 50% 45%,#0f1526 0%,#05070d 72%); cursor:grab; }}
aside {{ background:var(--papel); border-left:1px solid var(--linea); padding:16px; overflow-y:auto; display:flex; flex-direction:column; gap:12px; }}
h1 {{ margin:0; font-size:16px; color:var(--oro); }}
.leyenda {{ display:grid; grid-template-columns:1fr 1fr; gap:6px; font-size:11.5px; color:var(--suave); }}
.punto {{ display:inline-block; width:10px; height:10px; border-radius:50%; margin-right:6px; vertical-align:-1px; }}
#detalle {{ padding:10px; background:#070a12; border:1px solid var(--linea); border-left:3px solid var(--iris); min-height:92px; }}
#detalle b {{ display:block; color:var(--oro); margin-bottom:4px; word-break:break-word; }}
#detalle p {{ margin:0; color:var(--suave); font-size:12px; word-break:break-word; }}
button {{ background:#0b101b; color:var(--tinta); border:1px solid var(--linea); padding:6px 10px; cursor:pointer; font-weight:600; }}
button:hover {{ border-color:var(--iris); }}
@media (max-width:700px) {{ body {{ grid-template-columns:1fr; grid-template-rows:1fr 220px; }} aside {{ border-left:0; border-top:1px solid var(--linea); }} }}
</style>
</head>
<body>
<svg id="lienzo" viewBox="0 0 1100 720" aria-label="Grafo de ataque"></svg>
<aside>
  <h1>{titulo}</h1>
  <div id="stats"></div>
  <div class="leyenda">
    <span><i class="punto" style="background:#ffc400"></i>Programa</span>
    <span><i class="punto" style="background:#7a5cff"></i>Host / Sub</span>
    <span><i class="punto" style="background:#43e8d8"></i>IP / Puerto</span>
    <span><i class="punto" style="background:#37f0c0"></i>Web</span>
    <span><i class="punto" style="background:#ff3d8b"></i>Crítico / Alto</span>
    <span><i class="punto" style="background:#ff7a00"></i>Medio / Bajo</span>
  </div>
  <button id="btn-ruta">Resaltar ruta crítica</button>
  <button id="btn-recolocar">Recolocar grafo</button>
  <div id="detalle"><b>Selecciona un nodo</b><p>Haz clic en cualquier elemento para inspeccionar su relación y detalle.</p></div>
</aside>
<script>
const DATOS = {carga};
const svg = document.getElementById("lienzo");
const NS = "http://www.w3.org/2000/svg";
const el = (tag, attrs, parent) => {{
  const n = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {{}})) n.setAttribute(k, String(v));
  if (parent) parent.appendChild(n);
  return n;
}};
const colorNodo = (n) => {{
  if (n.tipo === "programa") return "#ffc400";
  if (n.tipo === "host") return "#7a5cff";
  if (n.tipo === "ip") return "#43e8d8";
  if (n.tipo === "puerto") return "#2ea8ff";
  if (n.tipo === "web") return "#37f0c0";
  if (n.severidad === "critica") return "#ff3d8b";
  if (n.severidad === "alta") return "#ff5f40";
  if (n.severidad === "media") return "#ffc400";
  return "#7a8aa0";
}};
const radioNodo = (n) => n.tipo === "programa" ? 20 : n.tipo === "hallazgo" ? 11 : 13;
const rutaSet = new Set(DATOS.ruta_critica || []);
let resaltar = false;
document.getElementById("stats").textContent = `${{DATOS.nodos.length}} nodos · ${{DATOS.aristas.length}} relaciones`;

const nodos = DATOS.nodos.map((n, i) => {{
  const ang = (i / Math.max(1, DATOS.nodos.length)) * Math.PI * 2;
  const dist = n.tipo === "programa" ? 0 : n.tipo === "host" ? 140 : n.tipo === "ip" ? 210 : n.tipo === "web" ? 260 : 320;
  return {{ ...n, x: 550 + Math.cos(ang) * dist, y: 360 + Math.sin(ang) * dist, vx: 0, vy: 0 }};
}});
const porId = Object.fromEntries(nodos.map((n) => [n.id, n]));
const aristas = DATOS.aristas.filter((a) => porId[a.de] && porId[a.a]);

function distribuir() {{
  for (let paso = 0; paso < 160; paso++) {{
    for (let i = 0; i < nodos.length; i++) {{
      for (let j = i + 1; j < nodos.length; j++) {{
        const a = nodos[i], b = nodos[j];
        let dx = b.x - a.x, dy = b.y - a.y, d2 = dx * dx + dy * dy + 1;
        const f = 3200 / d2;
        const d = Math.sqrt(d2);
        dx /= d; dy /= d;
        a.vx -= dx * f; a.vy -= dy * f; b.vx += dx * f; b.vy += dy * f;
      }}
    }}
    for (const ar of aristas) {{
      const a = porId[ar.de], b = porId[ar.a];
      const dx = b.x - a.x, dy = b.y - a.y, d = Math.sqrt(dx * dx + dy * dy) || 1;
      const f = (d - 115) * 0.045;
      a.vx += (dx / d) * f; a.vy += (dy / d) * f; b.vx -= (dx / d) * f; b.vy -= (dy / d) * f;
    }}
    for (const n of nodos) {{
      if (n.tipo === "programa") {{ n.x = 550; n.y = 360; n.vx = n.vy = 0; continue; }}
      n.vx += (550 - n.x) * 0.004; n.vy += (360 - n.y) * 0.004;
      n.x = Math.max(40, Math.min(1060, n.x + n.vx * 0.45));
      n.y = Math.max(40, Math.min(680, n.y + n.vy * 0.45));
      n.vx *= 0.65; n.vy *= 0.65;
    }}
  }}
  pintar();
}}

function pintar() {{
  svg.replaceChildren();
  const gA = el("g", {{}}, svg);
  const gN = el("g", {{}}, svg);
  for (const ar of aristas) {{
    const a = porId[ar.de], b = porId[ar.a];
    const enRuta = resaltar && rutaSet.has(ar.de) && rutaSet.has(ar.a);
    el("line", {{ x1: a.x, y1: a.y, x2: b.x, y2: b.y, stroke: enRuta ? "#ff3d8b" : "#2b3750", "stroke-width": enRuta ? 3 : 1.2, "stroke-opacity": resaltar && !enRuta ? 0.25 : 0.85 }}, gA);
  }}
  for (const n of nodos) {{
    const g = el("g", {{ transform: `translate(${{n.x}},${{n.y}})`, style: "cursor:pointer" }}, gN);
    const col = colorNodo(n), r = radioNodo(n), enRuta = !resaltar || rutaSet.has(n.id);
    el("circle", {{ r, fill: col, "fill-opacity": enRuta ? 0.92 : 0.22, stroke: "#05070d", "stroke-width": 2 }}, g);
    const t = el("text", {{ y: r + 12, "text-anchor": "middle", fill: enRuta ? "#e8e4dc" : "#566277", "font-size": 10 }}, g);
    t.textContent = n.etiqueta;
    g.addEventListener("click", () => {{
      const d = document.getElementById("detalle");
      d.replaceChildren();
      const b = document.createElement("b"); b.textContent = `${{n.tipo.toUpperCase()}} · ${{n.etiqueta}}`;
      const p = document.createElement("p"); p.textContent = n.detalle || "Sin detalles adicionales.";
      d.append(b, p);
    }});
  }}
}}
document.getElementById("btn-ruta").addEventListener("click", () => {{ resaltar = !resaltar; pintar(); }});
document.getElementById("btn-recolocar").addEventListener("click", distribuir);
distribuir();
</script>
</body>
</html>
"""


def guardar(estado: Estado, destino: Path, carpeta: Path | None = None) -> Path:
    escribir_privado(destino, renderizar_html(estado, carpeta))
    return destino
