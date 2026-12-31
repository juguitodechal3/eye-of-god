"""Lo tuyo no entra en git: ni a quién miras, ni lo que encuentras, ni tus claves."""

import os
import shutil
import subprocess
import unittest
from pathlib import Path

from tests.laboratorio import carpeta_temporal

RAIZ = Path(__file__).resolve().parent.parent


@unittest.skipUnless(shutil.which("git"), "no está git")
class Guardado(unittest.TestCase):
    def test_lo_tuyo_se_queda_en_tu_equipo(self):
        """Quien suba el programa a GitHub no puede subir de paso el nombre de un programa privado."""
        carpeta = Path(carpeta_temporal(self))
        shutil.copy(RAIZ / ".gitignore", carpeta)
        for nombre in ("acme.txt", "htb-10.10.11.5.txt", "resultados/acme/estado.json", "gustos.json", ".env", "prueba.log",
                       "alcance.ejemplo.txt", "ojodedios/firmas/nombres.txt"):
            (carpeta / nombre).parent.mkdir(parents=True, exist_ok=True)
            (carpeta / nombre).touch()
        limpio = os.environ | {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
        for orden in (("init", "-q"), ("add", "-A")):
            subprocess.run(["git", *orden], cwd=carpeta, env=limpio, check=True)
        dentro = subprocess.run(["git", "ls-files"], cwd=carpeta, env=limpio, check=True, capture_output=True, text=True).stdout.split()
        self.assertEqual(dentro, [".gitignore", "alcance.ejemplo.txt", "ojodedios/firmas/nombres.txt"])


if __name__ == "__main__":
    unittest.main()
