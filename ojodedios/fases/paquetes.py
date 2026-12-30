"""Paquetes que usa el código de un sitio y que en npm, el almacén público, no son de nadie: quien los registre puede acabar dentro de su programa.

A npm solo se le manda el nombre de cada paquete. No se registra ninguno.
"""

from __future__ import annotations

import json

from ..alcance import es_privada
from ..analisis.paquetes import de_texto
from ..fuentes import Descargador, ErrorFuente
from ..modelo import Hallazgo, cuenta, enumera, orden_curl
from ..motor import Contexto, Omitida
from .comun import webs_principales

NPM = "https://registry.npmjs.org/-"
TOPE = {"normal": 200, "profundo": 1000}
A_LA_VEZ = 4


def ejecutar(ctx: Contexto) -> str:
    usos = _usos(ctx)
    if not usos:
        raise Omitida("ningún sitio de internet enseña con qué paquetes está hecho")
    marcas = {r.split(".")[0] for r in ctx.alcance.raices()}
    # Primero los que llevan el nombre de la casa o van bajo una arroba: son los que pueden ser suyos y de nadie más.
    duenos = sorted({_dueno(n) for n in usos}, key=lambda n: (not any(m in n for m in marcas), not n.startswith("@"), n))
    tope = TOPE.get(ctx.opciones.modo, 200)
    if len(duenos) > tope:
        ctx.nota(f"De los {len(duenos)} nombres de paquetes que usan los sitios se buscaron en npm {tope}{'' if ctx.profundo else '; usa --profundo para más'}.")
    bajar, sin_saber = Descargador(cancelado=ctx.cancelado), 0
    for dueno, libre in ctx.paralelo(lambda d: _libre(bajar, d), duenos[:tope], A_LA_VEZ, "paquetes buscados en npm"):
        sin_saber += libre is None
        if libre:
            suyos = sorted(n for n in usos if _dueno(n) == dueno)
            ctx.hallazgo(_hallazgo(dueno, suyos, *usos[suyos[0]]))
    if sin_saber:
        ctx.nota(f"npm no contestó por {cuenta(sin_saber, 'paquete', 'paquetes')}: no se sabe si {'es' if sin_saber == 1 else 'son'} de alguien.")
    return f"{cuenta(len(usos), 'paquete', 'paquetes')} en el código de los sitios"


def _usos(ctx: Contexto) -> dict[str, tuple[str, str]]:
    """Paquete → el sitio y la dirección donde se ve. Solo de los que están en internet: lo de una red interna no sale de ella."""
    bases = [b for b in webs_principales(ctx) if (ip := ctx.estado.webs[b].get("ip")) and not es_privada(ip)]
    usos = {nombre: (b, url) for b in bases for nombre, url in ctx.estado.webs[b].get("paquetes", {}).items()}
    for b, r in ctx.paralelo(lambda b: ctx.pedir(f"{b}/package.json") if ctx.alcance.permite_url(f"{b}/package.json") else None, bases, titulo="sitios mirados"):
        if r is not None and r.estado == 200 and not r.es_html:
            usos = {nombre: (b, r.url) for nombre in de_texto(r.texto)} | usos
    return usos


def _dueno(nombre: str) -> str:
    """«@acme/ui» es de quien tenga «@acme»; los demás, de quien los registre."""
    return nombre.partition("/")[0]


def _libre(bajar: Descargador, dueno: str) -> bool | None:
    """¿Lo puede registrar cualquiera? Nada si npm no lo aclara."""
    try:
        dicho = json.loads(bajar(f"{NPM}/org/{dueno[1:]}/package" if dueno.startswith("@") else f"{NPM}/package/{dueno}/dist-tags"))
    except (ErrorFuente, ValueError):
        return None
    return dicho in ("Not Found", {"error": "Scope not found"})


def _hallazgo(dueno: str, suyos: list[str], base: str, url: str) -> Hallazgo:
    de_ambito = dueno.startswith("@")
    return Hallazgo(
        "paquete-sin-dueno", "Su código usa un paquete que en npm no es de nadie", "alta", "probable", base, url=url, parametro=dueno,
        descripcion="El sitio se monta con un paquete que no está en npm, el almacén público. Si el sistema que lo monta también lo busca ahí, quien registre ese nombre mete su código dentro (dependency confusion). "
                    "No lo registres sin permiso escrito del programa: basta con contarlo.",
        evidencia=f"en el código sale {enumera(suyos[:6])}, y npm dice que {'nadie tiene' if de_ambito else 'no existe'} «{dueno}»",
        reproducir=orden_curl(f"{NPM}/org/{dueno[1:]}/package" if de_ambito else f"{NPM}/package/{dueno}/dist-tags"),
        remedio="Registrad en npm ese nombre, o vuestra @, aunque sea vacío, y fijad en .npmrc de qué almacén sale cada paquete.",
        referencias=["https://medium.com/@alex.birsan/dependency-confusion-4a5d60fec610"])
