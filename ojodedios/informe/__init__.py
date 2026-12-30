"""Informe final: una página que se abre sin conexión, su copia en Markdown y listas para otras herramientas."""

from __future__ import annotations

from pathlib import Path

from .. import marcas
from ..modelo import Estado, escribir_privado
from .pagina import pagina
from .texto import markdown, nombres_vivos


def escribir(estado: Estado, carpeta: Path) -> Path:
    """Deja todos los ficheros en la carpeta y devuelve la ruta de la página."""
    carpeta = Path(carpeta)
    las_tuyas = marcas.leer(carpeta)
    listas = {
        "subdominios.txt": nombres_vivos(estado),
        "sitios.txt": sorted(estado.webs),
        "urls.txt": sorted(estado.urls),
    }
    for nombre, lineas in listas.items():
        escribir_privado(carpeta / nombre, "".join(f"{linea}\n" for linea in lineas))
    escribir_privado(carpeta / "informe.md", markdown(estado, las_tuyas))
    escribir_privado(carpeta / "informe.html", pagina(estado, carpeta, las_tuyas))
    return carpeta / "informe.html"
