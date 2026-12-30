"""Ninguna prueba lee ni pisa los gustos de quien las pasa: si alguna se olvida de poner los suyos, ahí no hay fichero que valga."""

from pathlib import Path

from ojodedios import gustos

gustos.FICHERO = Path("/dev/null/gustos.json")
