"""El escaneo contado en unas páginas: lo que le llega a una IA."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping

from ..informe.texto import CONFIANZA, SEVERIDAD, ficheros, presentacion, quien_es
from ..marcas import Marca, sin_falsos
from ..modelo import Estado, Hallazgo, cuenta, limpiar, numero, tamano
from .tapadera import Tapadera

TOPE = 80_000  # letras
FALLOS, PRODUCTOS, POR_PRODUCTO, EQUIPOS, SITIOS, ABIERTOS, NOTAS = 80, 25, 5, 40, 40, 25, 30


def relatar(e: Estado, las_marcas: Mapping[str, Marca], tapadera: Tapadera, tope: int = TOPE) -> str:
    """Sin secretos, sin nombres de verdad y sin signos con los que un texto del objetivo pueda salirse de su sitio."""
    e, _ = sin_falsos(e, las_marcas)
    partes = [
        presentacion(e) + ("" if e.fin else " No está terminado."),
        _lista("Fallos, del peor al más leve", (_fallo(h) for h in e.ordenados()[:FALLOS]), len(e.hallazgos), FALLOS),
        _lista("Versiones con CVE conocidos", (_producto(p) for p in e.cves[:PRODUCTOS]), len(e.cves), PRODUCTOS),
        _sospechosos(e),
        _lista("Equipos", (_equipo(ip, d) for ip, d in [*e.ips.items()][:EQUIPOS]), len(e.ips), EQUIPOS),
        _lista("Sitios web", (_sitio(base, w) for base, w in [*e.webs.items()][:SITIOS]), len(e.webs), SITIOS),
        _lista("Parámetros que merecen una mirada", _pistas(e)),
        _lista("Formularios", (f"{f['metodo']} {f['accion']}: {', '.join(c['nombre'] for c in f['campos'] if c['nombre'])[:200]}" for f in e.formularios[:20]), len(e.formularios), 20),
        _lista("Rutas encontradas", (f"{r['url']} ({r['estado']})" for r in e.rutas[:30]), len(e.rutas), 30),
        _lista("Lo que quedó sin comprobar", (limpiar(n, 300) for n in e.notas[:NOTAS]), len(e.notas), NOTAS)]
    texto = tapadera.tapar("\n\n".join(p for p in partes if p)).replace("<", "‹").replace(">", "›")
    return texto if len(texto) <= tope else texto[:tope].rpartition("\n")[0] + "\n(Aquí se corta. El resto está en el informe.)"


def _lista(titulo: str, lineas: Iterable[str], total: int = 0, tope: int = 0) -> str:
    if not (cuerpo := "\n".join(f"- {l}" for l in lineas)):
        return ""
    return f"{titulo}:\n{cuerpo}" + (f"\n- y {numero(total - tope)} más" if total > tope > 0 else "")


def _fallo(h: Hallazgo) -> str:
    prueba, sobre = limpiar(h.evidencia, 400), limpiar(h.descripcion, 300)
    return (f"[{h.corto}] {SEVERIDAD[h.severidad][0]}, {CONFIANZA[h.confianza].lower()}: {limpiar(h.titulo, 200)}. Está en {limpiar(h.url or h.activo, 200)}"
            + (f". Prueba: {prueba}" if prueba else "") + (f". {sobre}" if sobre else ""))


def _producto(p: dict) -> str:
    cves = "; ".join(f"{c['id']}, nota {c['nota']:g}" + (", ya se usa para atacar" if c["explotada"] else "") + (", hay exploit publicado" if c["exploit"] else "")
                     + (f", {c['epss']:.0%} de probabilidad de ataque en 30 días" if c["epss"] else "") + f": {limpiar(c['resumen'], 260)}" for c in p["lista"][:POR_PRODUCTO])
    resto = len(p["lista"]) - POR_PRODUCTO
    return f"{limpiar(p['producto'], 80)} {limpiar(p['version'], 40)}" + (f" ({p['paquete']}: puede llevar arreglos de la distribución)" if p.get("paquete") else "") + f", en {', '.join(limpiar(l, 120) for l in p['lugares'][:6])}" + (f" y {len(p['lugares']) - 6} sitios más" if len(p["lugares"]) > 6 else "") + f". {cves}" + (f"; y {resto} más" if resto > 0 else "")


def _sospechosos(e: Estado) -> str:
    malos = [f for f in ficheros(e) if f["motivo"]]
    lineas = []
    for f in malos[:ABIERTOS]:
        dentro = f.get("dentro", "")[:1_200].replace("\n", "\n    ")
        lineas.append(f"{limpiar(f['donde'], 300)} ({tamano(f['tamano'])}): {f['motivo']}" + (f". Lleva escrito:\n    {dentro}" if dentro else ". Se ha abierto y no es texto" if f.get("copia") else ". No se ha abierto"))
    return _lista("Ficheros sospechosos", lineas, len(malos), ABIERTOS)


def _equipo(ip: str, d: dict) -> str:
    puertos = ", ".join(" ".join(x for x in (n, limpiar(p["servicio"], 40), limpiar(p["producto"], 60), limpiar(p["version"], 40)) if x) for n, p in [*d["puertos"].items()][:40])
    partes = [", ".join([*d.get("nombres", ())][:6]) or d.get("equipo", {}).get("nombre", ""), quien_es(d), f"puertos: {puertos}" if puertos else "",
              cuenta(len(d["usuarios"]), "usuario", "usuarios") if d.get("usuarios") else "",
              "carpetas: " + ", ".join(f"{limpiar(c['nombre'], 60)} ({c['permiso']})" for c in d["carpetas"][:20]) if d.get("carpetas") else "",
              "además: " + ", ".join(f"{limpiar(titulo, 80)} ({len(lineas)})" for titulo, lineas in d["apuntes"].items()) if d.get("apuntes") else ""]
    return f"{ip}: " + "; ".join(p.rstrip(".") for p in partes if p)


def _sitio(base: str, w: dict) -> str:
    tecnologias = ", ".join(f"{limpiar(t, 60)} {limpiar(v or '', 30)}".strip() for t, v in [*w.get("tecnologias", {}).items()][:15])
    return f"{base} ({w['estado']}): «{limpiar(w['titulo'], 100)}»" + (f"; {tecnologias}" if tecnologias else "") + (f"; cortafuegos {', '.join(w['cortafuegos'])}" if w.get("cortafuegos") else "")


def _pistas(e: Estado) -> Iterable[str]:
    por_clase = defaultdict(list)
    for p in e.parametros.values():
        for clase in p["clases"]:
            por_clase[clase].append(p)
    return [f"{clase}: {', '.join(f'{limpiar(p["nombre"], 40)} en {limpiar(p["url"], 160)}' for p in ps[:4])}" + (f" y {len(ps) - 4} más" if len(ps) > 4 else "") for clase, ps in por_clase.items()]
