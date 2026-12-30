"""Los retratos fijos de cada dios: los de la galería, el informe y la terminal. Los saca del mismo motor que mueve los de la ventana.

    python3 taller/retratos.py

Hay que repetirlo si se toca una escultura (ojodedios/programa/web/dioses.js). Escribe ojodedios/datos/retratos.txt.
"""

import json
import sys
from math import atan2, cos, hypot, pi, sin
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))

import gi  # noqa: E402

gi.require_version("JavaScriptCore", "6.0")
from gi.repository import JavaScriptCore  # noqa: E402

from ojodedios import arte, panteon  # noqa: E402
from ojodedios.gustos import AZAR  # noqa: E402

COLUMNAS, FILAS = arte.ANCHO, arte.ALTO
RADIO, CENTRO, FINO = 16.4, 13.4, 0.73  # lo que ocupa y lo gordos que son los mechones: así se le reconoce en tan pocas letras
POSES = {}  # giro, además del suyo, y cabeceo
OJO = 1.3  # cuántas veces mayor que en la ventana: en tan pocas letras, si no, no se ve
ROTAS = {7: 2, 16: -2, 21: 2}  # filas en las que la señal se corre, y cuántas letras
ESCALONES = (0.24, 0.38, 0.55, 0.74, 0.92)


def motor():
    contexto = JavaScriptCore.Context.new()

    def js(codigo: str) -> str:
        valor = contexto.evaluate(codigo, -1)
        if fallo := contexto.get_exception():
            raise SystemExit(fallo.report())
        return valor.to_string()
    web = RAIZ / "ojodedios/programa/web"
    js("".join((web / f).read_text(encoding="utf-8") + "\n" for f in ("dioses.js", "arte.js")) + "0")
    return js


def retratar(js, cual: str) -> tuple[list[str], list[str]]:
    """Letras y tintas. Una tinta por color de la paleta y por cuánta luz le da."""
    dios = panteon.DIOSES[cual]
    colores = {"--tinta": "#f1ede2", "--oro": dios.oro, "--iris": dios.iris, "--tormenta": dios.tormenta, "--fantasma": dios.fantasma}
    giro, cabeceo = POSES.get(cual, (0, 0))
    hojas = json.loads(js(f"""(() => {{ const colores = {json.dumps(colores)}, q = Arte.cuadro({COLUMNAS}, {FILAS}, 0.5), nube = Arte.esculpir("{cual}", {FINO});
        nube.ojo = {{ ...nube.ojo, r: nube.ojo.r * {OJO} }};
        Arte.componer(q, {{ lugar: {{ c: {COLUMNAS / 2}, f: {CENTRO}, radio: {RADIO} }}, nube, giro: nube.pose + {giro}, cabeceo: {cabeceo}, halo: 0, lluvia: 0, tiempo: 1, ojo: {{ x: 0, y: 0, abierto: 1 }} }},
          Arte.tenir((nombre) => colores[nombre] ?? "#000000"));
        return JSON.stringify([q.que, q.letra, q.rojo, q.verde, q.azul].map((hoja) => Array.from(hoja))); }})()"""))
    figura = json.loads(js("JSON.stringify([Arte.QUE.figura, Arte.QUE.corona, Arte.QUE.ojo])"))
    puros = {nombre: _puro(tuple(int(valor[i:i + 2], 16) for i in (1, 3, 5))) for nombre, valor in colores.items()}
    puros["--tormenta"] = _puro(tuple(a * 0.6 + 255 * 0.4 for a in (int(dios.tormenta[i:i + 2], 16) for i in (1, 3, 5))))
    letras, tintas = [], []
    for fila in range(FILAS):
        l = t = ""
        for que, letra, *color in list(zip(*hojas))[fila * COLUMNAS:(fila + 1) * COLUMNAS]:
            if not letra or que not in figura:
                l, t = l + " ", t + "0"
                continue
            brillo, puro = max(color) / 255, _puro(color)
            candidatos = [nombre for nombre in puros if nombre != "--iris" or que == figura[2]]  # el color del ojo, solo en el ojo
            cual_color = min(candidatos, key=lambda nombre: sum((a - b) ** 2 for a, b in zip(puros[nombre], puro)))
            l += chr(letra)
            t += {"--tinta": lambda: str(1 + sum(brillo > e for e in ESCALONES)), "--oro": lambda: "87"[brillo > 0.5], "--iris": lambda: "ba"[brillo > 0.55],
                  "--tormenta": lambda: "cde"[min(2, int(brillo / 0.34))], "--fantasma": lambda: "f9"[brillo > 0.5]}[cual_color]()
        letras.append(l)
        tintas.append(t)
    for fila, corrida in ROTAS.items():
        letras[fila], tintas[fila] = _romper(letras[fila], tintas[fila], corrida)
    return letras, tintas


def _puro(color) -> tuple[float, ...]:
    return tuple(c / max(1, *color) for c in color)


def _romper(letras: str, tintas: str, corrida: int) -> tuple[str, str]:
    """La señal corrida: cian por el lado de donde viene y magenta por el otro."""
    a, z, n = len(letras) - len(letras.lstrip()), len(letras.rstrip()), abs(corrida)
    cuerpo, tinta = letras[a:z], tintas[a:z]
    if corrida > 0:
        nuevo, color = cuerpo[:n] + cuerpo, "b" * n + tinta[:-n] + "9" * n
    else:
        nuevo, color, a = cuerpo + cuerpo[-n:], "b" * n + tinta[n:] + "9" * n, a - n
    letras, tintas = (" " * a + nuevo).ljust(COLUMNAS)[:COLUMNAS], ("0" * a + color).ljust(COLUMNAS, "0")[:COLUMNAS]
    return letras, "".join("0" if l == " " else t for l, t in zip(letras, tintas))


def interrogacion() -> tuple[list[str], list[str]]:
    """El de «Al azar»: un gancho con volumen y, de punto, un ojo como los suyos."""
    gancho = [(0.46 * cos(a), -0.42 + 0.46 * sin(a)) for a in (pi * (1.02 + 1.32 * i / 40) for i in range(41))] + [(0.10, 0.02), (0.0, 0.14), (0.0, 0.30)]
    letras, tintas = [], []
    for fila in range(FILAS):
        l = t = ""
        for columna in range(COLUMNAS):
            x, y = (columna + 0.5 - COLUMNAS / 2) / 25, (fila + 0.5 - FILAS / 2) / 12.5
            lejos, nx, ny = min((_al_trazo(x, y, *a, *b) for a, b in zip(gancho, gancho[1:])), key=lambda trazo: trazo[0])
            r = hypot(x / 1.25, y - 0.74) / 0.235
            if lejos < 0.16:
                fondo = lejos / 0.16
                luz = max(0.0, (1 - fondo * fondo) ** 0.5 * 0.55 + fondo * (-0.55 * nx - 0.62 * ny) + 0.18)
                sombra = nx * 0.8 + ny * 0.5 > 0.25 and fondo > 0.45
                l += ".:~+*xsoa#%8W@"[min(13, int(luz * 15))]
                t += "cde"[min(2, int(luz * 5))] if sombra else "87"[luz > 0.42]
            elif r < 1:
                pupila = r < 0.30
                l += " " if pupila else "@" if 0.50 < r <= 0.80 else "|/-\\"[round(atan2(x, -(y - 0.74)) / (pi / 4)) % 4] if r <= 0.50 else "s"
                t += "0" if pupila else "a" if r <= 0.80 else "3"
            else:
                l, t = l + " ", t + "0"
        letras.append(l)
        tintas.append(t)
    return letras, tintas


def _al_trazo(x: float, y: float, ax: float, ay: float, bx: float, by: float) -> tuple[float, float, float]:
    """A cuánto queda un tramo recto, y en qué dirección se sale de él."""
    k = max(0.0, min(1.0, ((x - ax) * (bx - ax) + (y - ay) * (by - ay)) / ((bx - ax) ** 2 + (by - ay) ** 2)))
    dx, dy = x - ax - k * (bx - ax), y - ay - k * (by - ay)
    lejos = hypot(dx, dy) or 1e-9
    return lejos, dx / lejos, dy / lejos


def todos() -> str:
    js = motor()
    hojas = {cual: retratar(js, cual) for cual in panteon.DIOSES} | {AZAR: interrogacion()}
    return "\n".join(f"{cual}\n" + "".join(f"{l}  {t}\n" for l, t in zip(*hoja)) for cual, hoja in hojas.items())


if __name__ == "__main__":
    arte.RETRATOS.write_text(todos(), encoding="utf-8")
    print(f"Escrito {arte.RETRATOS}")
