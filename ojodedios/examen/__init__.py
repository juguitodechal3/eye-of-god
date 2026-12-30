"""El examen de la herramienta: la suelta contra una web con fallos conocidos y cuenta cuáles caza y cuántas veces se equivoca."""

from __future__ import annotations

import time
from collections.abc import Collection, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .. import escaneo, navegador
from ..alcance import Alcance
from ..consola import Consola
from ..modelo import AQUI, Estado, Hallazgo
from ..motor import Opciones
from ..sesion import Cuenta
from .web import Tienda

RITMO = 1000  # la web es de este equipo: no hay a quién molestar


@dataclass(frozen=True)
class Fallo:
    """Un fallo plantado y con qué hallazgo se da por cazado."""
    titulo: str
    ruta: str
    tipos: tuple[str, ...]
    parametro: str = ""
    necesita: str = ""  # lo que hace falta para poder verlo

    def es(self, h: Hallazgo) -> bool:
        ruta = urlsplit(h.url).path
        return h.tipo in self.tipos and (ruta == self.ruta or ruta.startswith(f"{self.ruta}/")) and self.parametro in ("", h.parametro)


FALLOS = (
    Fallo("XSS en un enlace", "/noticia", ("xss-reflejado",), "titulo"),
    Fallo("XSS en un buscador", "/buscar", ("xss-reflejado",), "q"),
    Fallo("Inyección SQL que enseña el error", "/catalogo", ("inyeccion-sql",), "orden"),
    Fallo("Inyección SQL a ciegas: cambia la página", "/producto", ("inyeccion-sql",), "id"),
    Fallo("Inyección SQL a ciegas: solo cambia el tiempo", "/envio", ("inyeccion-sql",), "zona"),
    Fallo("Inyección SQL en un número que va dentro de la dirección", "/libro", ("inyeccion-sql",), f"/libro/{AQUI}"),
    Fallo("Órdenes del sistema a ciegas", "/estado", ("inyeccion-de-ordenes",), "equipo"),
    Fallo("Redirección abierta", "/ir", ("redireccion-abierta",), "destino"),
    Fallo("Lectura de ficheros del servidor", "/descarga", ("lectura-de-ficheros",), "archivo"),
    Fallo("Inyección en una plantilla", "/saludo", ("inyeccion-de-plantilla",), "nombre"),
    Fallo("El servidor visita la dirección que le digan (SSRF)", "/vista-previa", ("ssrf",), "url"),
    Fallo("Página prohibida que se abre con una barra al final", "/almacen", ("prohibido-saltado",)),
    Fallo("Caché que se puede envenenar", "/revista", ("cache-envenenada",), "X-Forwarded-Host"),
    Fallo("Fichero .env a la vista", "/.env", ("env-expuesto",)),
    Fallo("Parámetro escondido que enseña claves", "/perfil", ("parametro-escondido",), "debug"),
    Fallo("Cookie que cualquier script puede leer", "/", ("cookie-insegura",), "visita"),
    Fallo("Cookie firmada con una clave que se adivina", "/", ("firma-adivinable",), "visita"),
    Fallo("Una consulta de GraphQL que da datos de todo el mundo", "/graphql", ("datos-expuestos",), "clientes"),
    Fallo("Datos privados en una dirección que solo monta el JavaScript", "/api/v2/usuarios", ("datos-expuestos",), necesita="navegador"),
    Fallo("XSS en el propio JavaScript de la página", "/oferta", ("xss-dom",), "#", necesita="navegador"),
    Fallo("La dirección cambia todos los objetos de la página y ejecuta código", "/rebajas", ("prototipo-contaminable",), "__proto__", necesita="navegador"),
    Fallo("XSS en un formulario que se envía", "/contacto", ("xss-reflejado",), "nombre"),
    Fallo("XSS que se queda guardado", "/opiniones", ("xss-almacenado",), "texto"),
    Fallo("XSS que solo ve quien atiende las incidencias", "/incidencias", ("xss-ciego",), "texto"),
    Fallo("Subida de ficheros que ejecuta programas", "/avatar", ("subida-sin-control",), "foto"),
    Fallo("XSS que solo se ve con cuenta", "/cuenta/buscar", ("xss-reflejado",), "q"),
    Fallo("SSRF que solo se ve con cuenta", "/cuenta/foto", ("ssrf",), "url"),
    Fallo("Caché que enseña a cualquiera la página de una cuenta", "/cuenta", ("cache-indiscreta",)),
    Fallo("Pase de cuenta que se acepta sin firma", "/cuenta/puntos", ("firma-sin-comprobar",), "pase"),
    Fallo("Una cuenta ve la factura de otra", "/factura", ("permisos-entre-cuentas",)),
)


@dataclass
class Nota:
    cazados: list[Fallo] = field(default_factory=list)
    escapados: list[Fallo] = field(default_factory=list)
    sin_mirar: list[Fallo] = field(default_factory=list)
    falsas: list[Hallazgo] = field(default_factory=list)
    segundos: float = 0
    peticiones: int = 0
    informe: Path | None = None

    @property
    def perfecta(self) -> bool:
        return not self.escapados and not self.falsas


def corregir(estado: Estado, plantados: Sequence[Fallo] = FALLOS, faltan: Collection[str] = ()) -> Nota:
    """Compara lo hallado con lo plantado. Lo que solo informa no cuenta ni a favor ni en contra."""
    nota, hallazgos = Nota(peticiones=estado.peticiones), list(estado.hallazgos.values())
    for fallo in plantados:
        if any(map(fallo.es, hallazgos)):
            nota.cazados.append(fallo)
        else:
            (nota.sin_mirar if fallo.necesita in faltan else nota.escapados).append(fallo)
    nota.falsas = [h for h in hallazgos if h.severidad != "info" and not any(fallo.es(h) for fallo in plantados)]
    return nota


class _PorFases(Consola):
    """Solo dice por dónde va: lo que se caza se cuenta al final, con la nota."""

    def fase(self, numero: int, total: int, titulo: str) -> None:
        self.avance(titulo, numero, total)

    def fin_fase(self, *_) -> None:
        pass

    aviso = hallazgo = fin_fase


def examinar(carpeta: Path) -> Nota:
    """Un escaneo de verdad contra la web de mentira. `carpeta` es donde se guarda, como cualquier otro."""
    inicio = time.monotonic()
    with Tienda() as tienda:
        alcance = Alcance.de_texto(f"@programa: Examen\n@autorizacion: es una web de mentira de este mismo equipo\n127.0.0.1:{tienda.puerto}\n")
        opciones = Opciones(ritmo=RITMO, externas=False, sin=["pasivo", "cves"], formularios=True, tocar=True, cuentas=len(Tienda.CUENTAS))
        estado, destino = escaneo.crear(alcance, opciones, "Examen", carpeta)
        escaneo.recorrer(alcance, estado, destino, _PorFases(), cuentas=[Cuenta(f"{tienda.direccion}/entrar", *c) for c in Tienda.CUENTAS])
    nota = corregir(estado, faltan={"navegador"} if navegador.falta() else ())
    nota.segundos, nota.informe = time.monotonic() - inicio, destino / "informe.html"
    return nota
