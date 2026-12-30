"""Qué ha cambiado entre dos escaneos, sin dar por arreglado lo que el segundo no volvió a mirar."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from .alcance import es_ip
from .modelo import Estado, Hallazgo
from .prioridad import host_de

FALLOS = (("Nuevo", "nuevos"), ("Ya no está", "idos"), ("No se volvió a mirar", "sin_mirar"))  # cómo se llama cada lista y dónde está
COSAS = (("Sitios nuevos", "sitios_nuevos"), ("Sitios que ya no están", "sitios_idos"), ("Puertos nuevos", "puertos_nuevos"), ("Puertos cerrados", "puertos_idos"),
         ("Nombres nuevos", "nombres_nuevos"), ("Nombres que ya no están", "nombres_idos"))
_FONDO = ("pasivo", "normal", "profundo")
_POR_DIRECCION = ("puertas", "escondidos", "vulns", "ciegas", "llamadas", "cuentas")
_SIN_CONTESTAR = ("pasivo", "dns")  # fases que no necesitan que el equipo conteste


@dataclass(frozen=True)
class Cambios:
    nuevos: list[Hallazgo]
    idos: list[Hallazgo]
    siguen: list[Hallazgo]
    sin_mirar: list[Hallazgo]  # estaban antes y esta vez no se ha comprobado
    sitios_nuevos: list[str]
    sitios_idos: list[str]
    puertos_nuevos: list[str]
    puertos_idos: list[str]
    nombres_nuevos: list[str]
    nombres_idos: list[str]


def comparar(antes: Estado, despues: Estado) -> Cambios:
    faltan = [h for h in antes.ordenados() if h.id not in despues.hallazgos]
    idos = [h for h in faltan if _se_volvio_a_mirar(h, antes, despues)]
    se_fueron = {h.id for h in idos}

    def cambios(de_antes: set[str], de_ahora: set[str], fase: str) -> tuple[list[str], list[str]]:
        return sorted(de_ahora - de_antes) if antes.hecha(fase) else [], sorted(de_antes - de_ahora) if despues.hecha(fase) and _igual_de_a_fondo(antes, despues) else []

    # Un equipo que esta vez no contesta no dice nada de sus puertos.
    vivos = {ip for ip, d in despues.ips.items() if d["puertos"]}
    return Cambios(
        [h for h in despues.ordenados() if h.id not in antes.hallazgos], idos, [h for h in despues.ordenados() if h.id in antes.hallazgos], [h for h in faltan if h.id not in se_fueron],
        *cambios(set(antes.webs), set(despues.webs), "web"), *cambios(_puertos(antes, vivos), _puertos(despues, set(despues.ips)), "puertos"), *cambios(set(antes.subdominios), set(despues.subdominios), "dns"))


def _puertos(e: Estado, equipos: set[str]) -> set[str]:
    return {f"{f'[{ip}]' if ':' in ip else ip}:{p}" for ip, d in e.ips.items() if ip in equipos for p in d["puertos"]}


def _igual_de_a_fondo(antes: Estado, despues: Estado) -> bool:
    a, b = antes.opciones, despues.opciones
    return _FONDO.index(a.get("modo", "normal")) <= _FONDO.index(b.get("modo", "normal")) and all(b.get(c) or not a.get(c) for c in ("formularios", "tocar", "navegador", "cuentas", "puertos", "escucha"))


def _se_paso_por(url: str, e: Estado) -> bool:
    return url in e.urls or any(r["url"] == url for r in e.rutas) or any(url in w.get("cerradas", ()) for w in e.webs.values())


def _se_volvio_a_mirar(h: Hallazgo, antes: Estado, despues: Estado) -> bool:
    """Se hizo la fase que lo encuentra, igual de a fondo, y ese sitio contestó. Ante la duda, no."""
    fases = [h.fase] if h.fase else [f for f in antes.fases if antes.hecha(f)]
    if not despues.fin or not fases or not all(despues.hecha(f) for f in fases) or not _igual_de_a_fondo(antes, despues):
        return False
    if h.fase in _SIN_CONTESTAR:
        return True
    if h.fase in _POR_DIRECCION and h.url and urlsplit(h.url).path.strip("/") and not _se_paso_por(h.url, despues):
        return False
    if h.activo.startswith(("http://", "https://")):
        return h.activo in despues.webs
    host = host_de(h.activo)
    if host is None:
        return True  # es de todo el programa
    if es_ip(host):
        return bool(despues.ips.get(host, {}).get("puertos"))
    return any(w["host"] == host for w in despues.webs.values()) or bool(despues.subdominios.get(host, {}).get("ips"))


def comparar_fotos(antes_dir, despues_dir) -> tuple[list[str], list[str], list[str]]:
    """Compara capturas de fotos/ por SHA-256: devuelve (nuevas, idas, cambiadas)."""
    import hashlib
    from pathlib import Path

    def hashes(carpeta: Path) -> dict[str, str]:
        fotos = carpeta / "fotos"
        if not fotos.is_dir():
            return {}
        return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(fotos.iterdir()) if p.is_file()}

    a, b = hashes(Path(antes_dir)), hashes(Path(despues_dir))
    nuevas = sorted(set(b) - set(a))
    idas = sorted(set(a) - set(b))
    cambiadas = sorted(n for n in set(a) & set(b) if a[n] != b[n])
    return nuevas, idas, cambiadas
