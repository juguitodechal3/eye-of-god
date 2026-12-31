"""Ninguna prueba lee ni pisa los gustos ni las claves de quien las pasa: si alguna se olvida de poner los suyos, ahí no hay fichero que valga."""

from pathlib import Path

from ojodedios import gustos
from ojodedios.oraculo import llaves

gustos.FICHERO = Path("/dev/null/gustos.json")
llaves.FICHERO = Path("/dev/null/claves-ia.json")
