"""Ningún patrón se cuelga con un texto hecho para eso, ni con uno raro de verdad: mientras busca, el programa entero se para."""

import ast
import importlib
import pkgutil
import re
import signal
import time
import unittest
from pathlib import Path

import ojodedios
from ojodedios.analisis import avisar, comparar, ficheros, js, paquetes, personales
from ojodedios.analisis.html import leer_pagina
from ojodedios.fases.virtuales import mencionados
from ojodedios.firmas.tecnologias import detectar
from ojodedios.red import Respuesta

RAIZ = Path(ojodedios.__path__[0])
FORMAS = {"search", "match", "fullmatch", "findall", "finditer", "sub", "split"}
DESDE_EL_PRINCIPIO = {"match", "fullmatch"}
LARGOS = ((2_500, 25_000, 30), (10_000, 50_000, 12))  # letras, y cuánto más puede tardar: con diez veces más texto, uno bueno tarda diez veces más y uno malo, cien
SOSPECHOSO, TOPE = 0.0004, 0.05  # segundos de trabajo: por debajo no merece la pena seguir mirando, o no hace daño
PIEZAS = ["a", "0", "A", "_", " ", "\t", "\n", "\r\n", " \n", '"', "'", "<", ">", "-", "=", "{", "}", "(", "[", ".", "/", "\\", ":", ",", ";", "@", "&", "%", "$", "a ", "a=", "a.", "a-", "/a", "a:", '"a', "a,", "0.", "1:",
          "//", "/*", "https://a.", "a@", "{a", "a(", "<!--", "<a ", "</", "Aa0", "\\u00", "eyJ", "eyJ-", '="', "a='", "<script ", "#\n", "# \n", "a=\n", "../", "%2", "&#", "<![CDATA[", "<a href=\"", "<input ", "<style>"]
# Leen algo corto o de este equipo, no lo que manda el objetivo.
APARTE = {"plantillas": "los ficheros de nuclei", "sesion": "lo escribe la persona", "alcance": "lo escribe la persona", "oraculo.tapadera": "un resumen con cada dato ya cortado"}


NUNCA = float("inf")


class _Tarda(Exception):
    pass


def _de_los_modulos():
    """(patrón, módulo, nombre) de lo que se compila al empezar, también dentro de listas y fichas."""
    def dentro(cosa, hondo=0):
        if isinstance(cosa, re.Pattern):
            yield cosa
        elif hondo < 5 and not isinstance(cosa, (str, bytes, type)):
            partes = cosa.items() if isinstance(cosa, dict) else cosa if isinstance(cosa, (list, tuple, set, frozenset)) else vars(cosa).values() if hasattr(cosa, "__dataclass_fields__") and hasattr(cosa, "__dict__") else ()
            for parte in partes:
                yield from dentro(parte, hondo + 1)
    for m in pkgutil.walk_packages(ojodedios.__path__, "ojodedios."):
        if not m.name.endswith("__main__") and "ventana" not in m.name and ".examen" not in m.name:
            for nombre, cosa in list(vars(importlib.import_module(m.name)).items()):
                if not nombre.startswith("__"):
                    yield from ((p, m.name.removeprefix("ojodedios."), nombre) for p in dentro(cosa))


def _de_las_funciones():
    """(patrón, dónde, cómo se usa) de los que se escriben donde se usan, y cómo usa cada módulo cada nombre."""
    sueltos, usos = [], {}
    for fichero in RAIZ.rglob("*.py"):
        modulo = ".".join(fichero.relative_to(RAIZ).with_suffix("").parts)
        if modulo.startswith("examen"):
            continue
        for n in ast.walk(ast.parse(fichero.read_text(encoding="utf-8"))):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in FORMAS:
                de = n.func.value
                if isinstance(de, ast.Name) and de.id == "re" and n.args and isinstance(n.args[0], ast.Constant):
                    modos = 0
                    for a in ast.walk(ast.Module([ast.Expr(x) for x in (*n.args[1:], *(k.value for k in n.keywords))], [])):
                        if isinstance(a, ast.Attribute) and isinstance(a.value, ast.Name) and a.value.id == "re":
                            modos |= getattr(re, a.attr)
                    sueltos.append((re.compile(n.args[0].value, modos), f"{modulo}:{n.lineno}", {n.func.attr}))
                elif isinstance(de, (ast.Name, ast.Attribute)):
                    usos.setdefault((modulo, de.id if isinstance(de, ast.Name) else de.attr), set()).add(n.func.attr)
    return sueltos, usos


def _todos():
    """Cada patrón una vez: {patrón: (dónde, si solo se prueba desde el principio del texto)}."""
    sueltos, usos = _de_las_funciones()
    como: dict[re.Pattern, tuple[str, set[str]]] = {}
    for p, modulo, nombre in _de_los_modulos():
        donde, vistos = como.setdefault(p, (f"{modulo}.{nombre}", set()))
        vistos |= usos.get((modulo, nombre)) or {"se usa desde una lista"}
    for p, donde, usado in sueltos:
        como.setdefault(p, (donde, set()))[1].update(usado)
    return {p: (donde, usado <= DESDE_EL_PRINCIPIO) for p, (donde, usado) in como.items()}


def _textos(patron: str):
    """Los de siempre, y otros con los trozos fijos del propio patrón, que es por donde se le engaña: (lo que va delante, lo que se repite)."""
    trozos = re.findall(r"[A-Za-z_:/\"'=<-]{3,20}", re.sub(r"\\.", " ", patron))[:5]
    yield from (("", p) for p in PIEZAS)
    yield from (("", t + p) for t in trozos for p in ("", "a", " ", '"', "-"))
    yield from ((t, p) for t in trozos[:3] for p in ("a", " ", "0", "\n", "a."))


def _parar(*_):
    raise _Tarda


class Cuelgues(unittest.TestCase):
    def test_ningun_patron_se_cuelga(self):
        todos = _todos()
        self.assertGreater(len(todos), 300)
        self.addCleanup(signal.signal, signal.SIGVTALRM, signal.signal(signal.SIGVTALRM, _parar))
        for p, (donde, al_principio) in todos.items():
            if not donde.startswith(tuple(APARTE)):
                with self.subTest(donde, patron=p.pattern[:100]):
                    self.assertEqual(self._lentos(p, al_principio), [])

    def _lentos(self, p: re.Pattern, al_principio: bool) -> list[str]:
        lentos = []
        for delante, pieza in _textos(p.pattern if isinstance(p.pattern, str) else p.pattern.decode("latin-1")):
            if self._crece_de_mas(p, al_principio, delante, pieza):
                lentos.append(f"{delante!r} y muchos {pieza!r}")
                if len(lentos) == 3:
                    break
        return lentos

    def _crece_de_mas(self, p: re.Pattern, al_principio: bool, delante: str, pieza: str) -> bool:
        """Se mira dos veces: los que buscan hasta unas miles de letras más allá solo lo parecen con textos cortos."""
        for corto, largo, veces in LARGOS:
            antes = self._tarda(p, al_principio, delante, pieza, corto, 0.2)
            if antes < SOSPECHOSO or antes < NUNCA and self._tarda(p, al_principio, delante, pieza, largo, max(TOPE, veces * antes)) < NUNCA:
                return False
        return True

    def _tarda(self, p: re.Pattern, al_principio: bool, delante: str, pieza: str, largo: int, tope: float) -> float:
        texto = delante + pieza * (largo // len(pieza)) + "\x01"
        texto = texto if isinstance(p.pattern, str) else texto.encode("latin-1")
        antes = time.process_time()
        try:  # por fuera de todo: el aviso puede llegar mientras se para el reloj
            try:
                signal.setitimer(signal.ITIMER_VIRTUAL, tope)
                p.match(texto) if al_principio else p.sub(texto[:0], texto)
            finally:
                signal.setitimer(signal.ITIMER_VIRTUAL, 0)
        except _Tarda:
            return NUNCA
        return time.process_time() - antes

    def test_ninguna_pagina_cuelga_a_quien_la_lee(self):
        def respuesta(texto):
            return Respuesta("GET", "https://a.acme.com/", 200, [("Content-Type", "text/html")], texto.encode())
        quienes = {
            "enlaces y formularios": lambda t: leer_pagina(t, "https://a.acme.com/"), "secretos": js.secretos, "direcciones": js.endpoints, "nombres": lambda t: js.nombres_en_texto(t, ["acme.com"]), "cubos": js.cubos,
            "mapa": lambda t: js.mapa_de_fuentes(t, "https://a.acme.com/a.js"), "datos personales": personales.mirar, "paquetes": paquetes.de_texto, "a quién se avisa": avisar.leer, "lo que dice": lambda t: comparar.lo_dicho(respuesta(t)),
            "tecnologías": lambda t: detectar(respuesta(t), leer_pagina("", "https://a.acme.com/")), "nombres de la portada": lambda t: mencionados(respuesta(t), leer_pagina("", "https://a.acme.com/")), "un documento": lambda t: ficheros.leer_texto(t.encode()),
        }
        self.addCleanup(signal.signal, signal.SIGVTALRM, signal.signal(signal.SIGVTALRM, _parar))
        for quien, leer in quienes.items():
            for pieza in PIEZAS:
                with self.subTest(quien, pieza=pieza):
                    try:
                        signal.setitimer(signal.ITIMER_VIRTUAL, 0.5)
                        leer("<html>" + pieza * (60_000 // len(pieza)) + "\x01")
                    except _Tarda:
                        self.fail("se cuelga")
                    finally:
                        signal.setitimer(signal.ITIMER_VIRTUAL, 0)


if __name__ == "__main__":
    unittest.main()
