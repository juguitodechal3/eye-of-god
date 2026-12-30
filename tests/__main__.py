"""Ejecuta todas las pruebas, un proceso por clase:  python3 -m tests [filtro]"""

import subprocess
import sys
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from itertools import chain
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
A_LA_VEZ = 9  # casi todas pasan más tiempo esperando que calculando
LENTOS = ("tests.test_escaneo.", "tests.test_vulns.", "tests.test_recon.", "tests.test_ventana.")  # van delante: así no se queda ninguno solo al final
SOLAS = ".Rapidez"  # las que miden cuánto tarda algo van detrás, de una en una: con el equipo ocupado saldría cualquier cosa


def clases(suite: unittest.TestSuite) -> dict[str, None]:
    """Nombre completo de cada clase con pruebas, sin repetir."""
    nombres = {}
    for x in suite:
        nombres |= clases(x) if isinstance(x, unittest.TestSuite) else {x.id().rsplit(".", 1)[0]: None}
    return nombres


def ejecutar(clase: str) -> tuple[str, int, str, float]:
    inicio = time.monotonic()
    r = subprocess.run([sys.executable, "-W", "error::ResourceWarning", "-m", "unittest", clase], cwd=RAIZ, capture_output=True, text=True)
    return clase, r.returncode, r.stderr, time.monotonic() - inicio


if __name__ == "__main__":
    todas = [c for c in clases(unittest.defaultTestLoader.discover(str(RAIZ / "tests"), top_level_dir=str(RAIZ))) if not sys.argv[1:] or sys.argv[1] in c]
    todas.sort(key=lambda clase: not clase.startswith(LENTOS))
    juntas, solas = ([clase for clase in todas if clase.endswith(SOLAS) is sola] for sola in (False, True))
    fallos = pruebas = 0
    inicio = time.monotonic()
    with ThreadPoolExecutor(A_LA_VEZ) as ejecutor:
        for clase, codigo, salida, segundos in chain(ejecutor.map(ejecutar, juntas), map(ejecutar, solas)):
            pruebas += int(salida.rpartition("Ran ")[2].split()[0]) if "Ran " in salida else 0
            print(f"{'bien ' if codigo == 0 else 'FALLA'} {segundos:5.1f} s  {clase.removeprefix('tests.')}")
            if codigo or "Exception ignored" in salida:
                fallos += 1
                print(salida)
    print(f"\n{pruebas} pruebas en {len(todas)} clases, {time.monotonic() - inicio:.0f} s. {'Todo bien.' if not fallos else f'{fallos} clases con fallos.'}")
    sys.exit(bool(fallos or not todas))
