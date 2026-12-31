"""La orden «eyeofgod»: entiende lo que se pide y cuenta en la terminal cómo va."""

from __future__ import annotations

import argparse
import getpass
import html
import os
import re
import shlex
import shutil
import signal
import sys
import tempfile
import threading
import time
import webbrowser
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import replace
from pathlib import Path

from . import __version__, comparacion as cambios, escaneo, examen, externas, gustos, hosts, importar, informe, marcas, programas, vigilar
from .alcance import Alcance, ErrorAlcance, es_ip
from .consola import Consola
from .dns import leer_servidor
from .escaneo import RITMO, ErrorUso, SinPermiso, cargar
from .informe import exportar as exp_informe, grafo as grafo_informe
from .informe.texto import PROGRAMA, SEVERIDAD, comparacion, fallos_de, fecha, frase, orden_ojo, presentacion, sin_fallos
from .informe.reporte import reporte
from .modelo import SEVERIDADES, Estado, Hallazgo, cuenta, limpiar
from .motor import FaseNecesaria, Opciones
from .oraculo import ErrorOraculo, Oraculo
from .oraculo.motores import MOTORES
from .prioridad import ordenar
from .programa import instalacion
from .programa.servidor import Servidor
from .programa.trabajo import Trabajo
from .red import leer_proxy
from .sesion import Cuenta

CORRECTO, FALLO, MAL_USO, INTERRUMPIDO = 0, 1, 2, 130
MAXIMO_HILOS = 200
EN_PANTALLA = 5  # hosts por los que empezar; el resto está en el informe
ESPERA_AL_SALIR = 1.5
ABANDONO = 300  # segundos sin que la página pregunte nada para darla por cerrada; de fondo, el navegador la deja preguntar una vez por minuto
RESULTADOS = Path(__file__).resolve().parent.parent / "resultados"  # los de la ventana, se abra desde donde se abra

EJEMPLO = """\
    @programa: Acme
    @autorizacion: https://acme.example/recompensas
    acme.example
    *.acme.example
    !pagos.acme.example
"""
SIN_ALCANCE = """no encuentro el fichero de alcance «{ruta}».

La orden escanear no acepta dominios sueltos: necesita un fichero con lo que tu permiso cubre.
Por ejemplo, acme.txt:

{ejemplo}
Y después:  {orden}"""
SIN_PERMISO = """a {ruta} le falta la línea «@autorizacion: …».

Escribe ahí de dónde sale tu permiso: la dirección del programa de recompensas, el contrato o que el sitio es tuyo.
Sin ella solo se pueden mirar fuentes públicas, que no envían nada al objetivo:

    {orden}"""

# argparse solo habla inglés; estos son los textos suyos que se llegan a ver.
_TRADUCCION = {
    "usage: ": "uso: ", "options": "opciones", "positional arguments": "qué indicar",
    "show this help message and exit": "muestra esta ayuda", "show program's version number and exit": "muestra la versión",
    "%(prog)s: error: %(message)s\n": "%(prog)s: %(message)s\n", "argument %(argument_name)s: %(message)s": "%(argument_name)s: %(message)s",
    "the following arguments are required: %s": "falta indicar %s", "unrecognized arguments: %s": "no conozco %s",
    "expected one argument": "necesita un valor", "expected at least one argument": "necesita al menos un valor", "not allowed with argument %s": "no se puede usar junto con %s",
    "invalid choice: %(value)r (choose from %(choices)s)": "no conozco «%(value)s»; las órdenes son %(choices)s",
    "ignored explicit argument %r": "no lleva ningún valor, y has escrito %r",
}
argparse._ = lambda texto: _TRADUCCION.get(texto, texto)


# ---- entrada ---------------------------------------------------------------

def lanzar() -> None:
    """Punto de entrada desde la terminal."""
    codigo = principal()
    # Al interrumpir pueden quedar hilos esperando a un servidor lento. Ya está todo guardado:
    # se les da un momento para limpiar y se sale sin dejar ningún programa enviando tráfico.
    externas.parar_todo()
    limite = time.monotonic() + ESPERA_AL_SALIR
    for hilo in threading.enumerate():
        if hilo is not threading.current_thread() and not hilo.daemon:
            hilo.join(max(0, limite - time.monotonic()))
    with suppress(OSError):
        sys.stdout.flush()
        sys.stderr.flush()
    os._exit(codigo)


def principal(argumentos: list[str] | None = None) -> int:
    os.umask(0o077)  # aquí se guardan fallos sin parchear: que solo los lea quien los busca
    for salida in (sys.stdout, sys.stderr):
        if hasattr(salida, "reconfigure"):
            salida.reconfigure(errors="replace")
    analizador = _analizador()
    pedido = analizador.parse_args(argumentos)
    if pedido.accion is None:
        if not any(os.environ.get(pantalla) for pantalla in ("WAYLAND_DISPLAY", "DISPLAY")):
            analizador.print_help()
            return MAL_USO
        pedido = analizador.parse_args(["abrir"])
    try:
        return pedido.accion(pedido, Consola())
    except (ErrorUso, FaseNecesaria) as e:
        return _quejarse(e, MAL_USO)
    except OSError as e:
        return _quejarse(f"{e.strerror or e}: {e.filename}" if e.filename else e, FALLO)
    except KeyboardInterrupt:
        return INTERRUMPIDO


def _quejarse(motivo, codigo: int) -> int:
    print(f"eyeofgod: {motivo}", file=sys.stderr)
    return codigo


def _analizador() -> argparse.ArgumentParser:
    ojo = argparse.ArgumentParser(prog="eyeofgod", allow_abbrev=False, description="Reconocimiento completo y detección de vulnerabilidades dentro de un alcance autorizado.",
                                  epilog="Sin ninguna orden abre su ventana. Desde la terminal se empieza así: eyeofgod escanear mi-alcance.txt")
    ojo.add_argument("--version", action="version", version=f"Eye of God {__version__}")
    ojo.set_defaults(accion=None)
    ordenes = ojo.add_subparsers(title="órdenes", metavar="ORDEN")

    def orden(nombre: str, accion, ayuda: str) -> argparse.ArgumentParser:
        nueva = ordenes.add_parser(nombre, help=ayuda, description=ayuda[0].upper() + ayuda[1:] + ".", allow_abbrev=False)
        nueva.set_defaults(accion=accion)
        return nueva

    v = orden("abrir", _abrir, "abre la ventana: ahí escribes una IP o un dominio y miras cómo va")
    v.add_argument("--navegador", action="store_true", help="en tu navegador, en vez de en su propia ventana")
    orden("instalar", _instalar, "pone el programa en el menú de tu escritorio y en tu terminal, sin ser administrador")
    orden("desinstalar", _desinstalar, "lo quita de ahí; el programa y los resultados se quedan donde están")
    claves = ", ".join(f.clave for f in escaneo.FASES)
    e = orden("escanear", _escanear, "recorre de principio a fin lo que cubre un fichero de alcance")
    e.add_argument("alcances", metavar="ALCANCE", nargs="+", type=Path, help="fichero con lo que se puede probar; si das varios, van uno detrás de otro")
    modo = e.add_mutually_exclusive_group()
    modo.add_argument("--pasivo", dest="modo", action="store_const", const="pasivo", help="solo fuentes públicas: no envía nada al objetivo")
    modo.add_argument("--profundo", dest="modo", action="store_const", const="profundo", help="todos los puertos, o los 1000 más comunes si son muchos equipos, más páginas y diccionarios grandes; puede tardar horas")
    e.add_argument("--todos-los-puertos", dest="puertos", action="store_const", const="todos", default="", help="los 65535 de cada equipo, sean cuantos sean")
    e.add_argument("--ritmo", metavar="N", type=_ritmo, help=f"peticiones por segundo a cada host ({RITMO:g} si no lo dices tú ni el alcance)")
    e.add_argument("--hilos", metavar="N", type=_hilos, default=20, help="tareas a la vez (20)")
    e.add_argument("--solo", metavar="FASES", type=_fases, default=[], help=f"haz solo estas fases y las que necesiten, separadas por comas: {claves}")
    e.add_argument("--sin", metavar="FASES", type=_fases, default=[], help="sáltate estas fases")
    e.add_argument("--sin-externas", dest="externas", action="store_false", help="no uses nmap, ffuf, subfinder ni nuclei aunque estén instalados")
    e.add_argument("--sin-oast", dest="oast", action="store_false", help="que nuclei no use servidores de terceros para detectar fallos a ciegas")
    e.add_argument("--escucha", metavar="IP", type=_escucha, help="dirección de tu equipo, con su puerto o sin él, a la que el objetivo puede llamar: con ella se ve si el servidor visita la que se le dé. En redes privadas no hace falta")
    e.add_argument("--formularios", action="store_true", help="rellena y envía los formularios para buscar fallos; puede dejar mensajes de prueba en el sitio")
    e.add_argument("--tocar", action="store_true", help="para laboratorios: prueba también a cambiar cosas (subir ficheros, escribir en carpetas compartidas y las plantillas de nuclei que dejan rastro). Solo toca equipos de redes privadas")
    e.add_argument("--cuenta", metavar="SITIO", action="append", default=[], help="entra con una cuenta tuya y mira lo que solo se ve dentro; te pide el usuario y la clave y no los guarda. Repítela con otra cuenta para ver si una llega a lo de la otra")
    e.add_argument("--diccionario", metavar="FICHERO", type=_fichero, help="rutas que probar con ffuf, también dentro de cada carpeta que aparezca; se usa en redes privadas y con --profundo")
    e.add_argument("--semillas", metavar="FICHERO", type=_fichero, help="rutas iniciales desde un JSON OpenAPI/Postman o un fichero de URLs (una por línea)")
    e.add_argument("--proxy", metavar="URL", type=_proxy, help="pasa el tráfico web por aquí, por ejemplo http://127.0.0.1:8080 para Burp")
    e.add_argument("--resolvers", metavar="IPS", type=_resolvers, default=[], help="servidores DNS separados por comas, o un fichero con uno por línea")
    e.add_argument("--salida", metavar="CARPETA", type=Path, default=Path("resultados"), help="dónde guardar los resultados (resultados)")

    e.add_argument("--avisar", action="store_true", help="al terminar, un aviso en el escritorio si hay fallos nuevos; lo usa «vigilar»")

    c = orden("continuar", _continuar, "sigue un escaneo interrumpido y repite las fases que fallaron o se omitieron")
    c.add_argument("carpeta", metavar="CARPETA", type=Path, help="la que creó el escaneo")
    c.add_argument("--cuenta", metavar="SITIO", action="append", default=[], help="como en escanear: las cuentas no se guardan y hay que volver a darlas")
    i = orden("informe", _informe, "vuelve a generar el informe de un escaneo")
    i.add_argument("carpeta", metavar="CARPETA", type=Path, help="la que creó el escaneo")
    m = orden("marcar", _marcar, "apunta que un fallo ya lo has reportado, que es falso, o una nota; sin número, enseña lo marcado")
    m.add_argument("carpeta", metavar="CARPETA", type=Path, help="la que creó el escaneo")
    m.add_argument("numero", metavar="NUMERO", nargs="?", help="el del fallo: sale en el informe")
    m.add_argument("estado", metavar="reportado|falso|nada", nargs="?", choices=(*marcas.ESTADOS, "nada"), help="«falso» lo aparta del informe; «nada» quita la marca")
    m.add_argument("--nota", metavar="TEXTO", help="lo que quieras recordar de ese fallo")
    k = orden("comparar", _comparar, "qué ha cambiado entre dos escaneos; con uno solo, lo compara con el anterior del mismo programa")
    k.add_argument("carpeta", metavar="CARPETA", type=Path, help="la que creó el escaneo")
    k.add_argument("otra", metavar="OTRA", type=Path, nargs="?", help="la de otro escaneo; da igual cuál escribas antes")
    r = orden("reporte", _reporte, "convierte un fallo en un reporte listo para pegar en HackerOne, Bugcrowd y similares")
    r.add_argument("carpeta", metavar="CARPETA", type=Path, help="la que creó el escaneo")
    r.add_argument("numero", metavar="NUMERO", help="el del fallo: sale en el informe")
    r.add_argument("--ingles", action="store_true", help="en inglés")
    ex = orden("exportar", _exportar, "exporta un escaneo a SARIF 2.1.0, JSON estructurado o CSV")
    ex.add_argument("carpeta", metavar="CARPETA", type=Path, help="la que creó el escaneo")
    ex.add_argument("--formato", choices=exp_informe.FORMATOS, default="sarif", help="sarif, json o csv (sarif)")
    ex.add_argument("--salida", metavar="FICHERO", type=Path, help="dónde guardarlo; si no, sale por pantalla")
    gr = orden("grafo", _grafo, "genera un grafo interactivo en HTML con activos, puertos, sitios y hallazgos")
    gr.add_argument("carpeta", metavar="CARPETA", type=Path, help="la que creó el escaneo")
    gr.add_argument("--salida", metavar="FICHERO", type=Path, help="dónde guardarlo (grafo.html dentro de la carpeta)")
    im = orden("importar", _importar, "extrae hosts, rutas y parámetros de un esquema OpenAPI/Swagger JSON o colección Postman")
    im.add_argument("fichero", metavar="FICHERO", type=Path, help="fichero JSON de OpenAPI/Swagger o Postman")
    im.add_argument("--salida", metavar="FICHERO", type=Path, help="dónde escribir las rutas extraídas")
    p = orden("preguntar", _preguntar, "el dios te cuenta lo que ha visto en un escaneo, o contesta a tu pregunta")
    p.add_argument("carpeta", metavar="CARPETA", type=Path, help="la que creó el escaneo")
    p.add_argument("pregunta", metavar="PREGUNTA", nargs="*", help="lo que quieras saber; sin ella, un resumen")
    p.add_argument("--con", choices=tuple(MOTORES), help="quién piensa esta vez: " + "; ".join(f"{clave}, {m.nombre}" for clave, m in MOTORES.items()) + ". Si no, lo que tengas en Personalizar")
    v = orden("vigilar", _vigilar, "repite un escaneo solo, cada cierto tiempo, y avisa si aparece algo nuevo; a secas, enseña lo que se vigila")
    v.add_argument("alcance", metavar="ALCANCE", type=Path, nargs="?", help="fichero con lo que tu permiso cubre")
    v.add_argument("--cada", metavar="TIEMPO", choices=tuple(vigilar.CADA), default="1d", help=f"cada cuánto: {', '.join(vigilar.CADA)} (1d)")
    v.add_argument("--dejar", action="store_true", help="deja de vigilarlo y borra lo que se escribió para hacerlo")
    t = orden("traer", _traer, "trae el alcance de un programa de HackerOne, Bugcrowd, Intigriti o YesWeHack y lo escribe en un fichero")
    t.add_argument("programa", metavar="PROGRAMA", help="la dirección de su página, o «hackerone/nombre»")
    t.add_argument("--salida", metavar="FICHERO", type=Path, help="dónde escribirlo; si no, se llama como el programa")
    h = orden("hosts", _hosts, "apunta en /etc/hosts los nombres que encontró un escaneo, para abrirlos en tu navegador")
    h.add_argument("carpeta", metavar="CARPETA", type=Path, help="la que creó el escaneo")
    h.add_argument("--quitar", action="store_true", help="quita de /etc/hosts las líneas de este programa")
    h.add_argument("--ver", action="store_true", help="solo enseña lo que haría y la orden para copiar")
    a = orden("alcance", _alcance, "explica qué permite un fichero de alcance, sin enviar nada")
    a.add_argument("fichero", metavar="ALCANCE", type=Path, help="fichero que revisar")
    a.add_argument("destinos", metavar="DESTINO", nargs="*", help="URL o host por los que preguntar; el código de salida es 1 si alguno queda fuera")
    orden("herramientas", _herramientas, "dice qué herramientas externas hay y qué aportan")
    x = orden("examen", _examen, "le pone nota al programa: lo suelta contra una web de mentira, de este equipo, con fallos conocidos")
    x.add_argument("--salida", metavar="CARPETA", type=Path, help="guarda ahí el informe del examen; si no, se borra al acabar")
    return ojo


# ---- valores de las opciones -----------------------------------------------

def _escucha(texto: str) -> str:
    ip, _, puerto = texto.rpartition(":") if re.search(r"(?:\]|^[^:]+):\d+$", texto) else (texto, "", "1")
    if not es_ip(ip.strip("[]")) or not 0 < int(puerto) < 65536:
        raise argparse.ArgumentTypeError("quiere una IP tuya, con su puerto o sin él: 203.0.113.7 o 203.0.113.7:8000")
    return texto


def _ritmo(texto: str) -> float:
    try:
        return escaneo.leer_ritmo(texto)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def _hilos(texto: str) -> int:
    if not texto.isdecimal() or not 0 < int(texto) <= MAXIMO_HILOS:
        raise argparse.ArgumentTypeError(f"tiene que ser un número entre 1 y {MAXIMO_HILOS}")
    return int(texto)


def _fases(texto: str) -> list[str]:
    existen = [f.clave for f in escaneo.FASES]
    pedidas = [p.strip().lower() for p in texto.split(",") if p.strip()]
    extranas = [p for p in pedidas if p not in existen]
    if extranas or not pedidas:
        raise argparse.ArgumentTypeError(f"no existe la fase «{', '.join(extranas)}»; hay {', '.join(existen)}")
    return pedidas


def _fichero(texto: str) -> str:
    if not Path(texto).is_file():
        raise argparse.ArgumentTypeError(f"no existe el fichero «{texto}»")
    return str(Path(texto).resolve())


def _proxy(texto: str) -> str:
    try:
        leer_proxy(texto)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from None
    return texto


def _resolvers(texto: str) -> list[str]:
    fichero = Path(texto)
    trozos = fichero.read_text(encoding="utf-8", errors="replace").splitlines() if fichero.is_file() else texto.split(",")
    servidores = [s for t in trozos if (s := t.partition("#")[0].strip())]
    try:
        for s in servidores:
            leer_servidor(s)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from None
    return servidores


# ---- órdenes ---------------------------------------------------------------

def _abrir(pedido: argparse.Namespace, consola: Consola) -> int:
    if not pedido.navegador:
        try:
            from .programa import ventana
        except (ImportError, ValueError):  # ValueError: hay PyGObject, pero no la biblioteca que se le pide
            consola.linea("Para tener ventana propia faltan PyGObject, GTK 4 o WebKitGTK 6.")
        else:
            return ventana.abrir(RESULTADOS)
    return _abrir_en_el_navegador(consola)


def _abrir_en_el_navegador(consola: Consola) -> int:
    """La clave de la sesión va dentro de una página que solo lee el usuario: en la orden del navegador la vería cualquiera."""
    trabajo = Trabajo(RESULTADOS)
    servidor = Servidor(trabajo)
    servidor.empezar()
    try:
        with _paradas_ordenadas(), tempfile.TemporaryDirectory(prefix="eyeofgod-") as carpeta:
            puerta = Path(carpeta) / "abrir.html"
            puerta.write_text(f'<!doctype html><meta charset="utf-8"><title>Eye of God</title><meta http-equiv="refresh" content="0;url={html.escape(servidor.direccion)}">', encoding="utf-8")
            consola.linea("Eye of God se abre en tu navegador. No cierres esta terminal: con Ctrl+C se para y se guarda lo escaneado.")
            if not webbrowser.open(puerta.as_uri()):
                consola.linea(f"No encuentro ningún navegador. Abre tú esta página: {puerta}")
            while trabajo.ocupado or time.monotonic() - servidor.ultima_orden < ABANDONO:
                time.sleep(min(1, ABANDONO))
        consola.linea("La página está cerrada: el programa también se cierra.")
    except KeyboardInterrupt:
        trabajo.parar()
        trabajo.esperar(20)
    finally:
        servidor.cerrar()
    return CORRECTO


def _instalar(_: argparse.Namespace, consola: Consola) -> int:
    escritos = instalacion.instalar()
    consola.linea("Eye of God ya está en tu menú. Se ha escrito solo esto:")
    for fichero in escritos:
        consola.linea(f"  {fichero}")
    enlace = instalacion.enlace()
    if enlace not in escritos:
        consola.linea(f"{enlace} no es de este programa, así que no se ha tocado. En la terminal escribe {orden_ojo()}")
    elif Path(shutil.which(enlace.name) or "") != enlace:
        consola.linea(f"Para usarlo en la terminal con solo escribir {enlace.name}, añade {enlace.parent} a tu PATH.")
    consola.linea("Si mueves la carpeta del programa, repite esta orden. Para quitarlo: eyeofgod desinstalar")
    return CORRECTO


def _desinstalar(_: argparse.Namespace, consola: Consola) -> int:
    quitados = instalacion.desinstalar()
    if not quitados:
        consola.linea("No estaba instalado.")
        return CORRECTO
    consola.linea("Se ha quitado:")
    for fichero in quitados:
        consola.linea(f"  {fichero}")
    consola.linea(f"El programa y sus resultados siguen en {PROGRAMA.parent}")
    return CORRECTO


def _escanear(pedido: argparse.Namespace, consola: Consola) -> int:
    trabajos = [_preparar(ruta, pedido, consola) for ruta in pedido.alcances]  # todos antes de empezar con ninguno
    cuentas = _pedir_cuentas(pedido.cuenta)
    for alcance, opciones, programa in trabajos:
        estado, carpeta = escaneo.crear(alcance, opciones, programa, pedido.salida)
        if codigo := _recorrer(alcance, estado, carpeta, consola, cuentas):
            return codigo
        if pedido.avisar and (mal := vigilar.avisar(estado, carpeta)):
            consola.aviso(mal)
    return CORRECTO


def _continuar(pedido: argparse.Namespace, consola: Consola) -> int:
    carpeta, estado = cargar(pedido.carpeta)
    alcance = _leer_alcance(carpeta / "alcance.txt")
    if escaneo.completo(estado):
        consola.linea(f"Este escaneo ya está completo: {carpeta / 'informe.html'}")
        return CORRECTO
    cuentas = _pedir_cuentas(pedido.cuenta)
    estado.opciones["cuentas"] = len(cuentas) or estado.opciones.get("cuentas", 0)
    return _recorrer(alcance, estado, carpeta, consola, cuentas)


def _informe(pedido: argparse.Namespace, consola: Consola) -> int:
    carpeta, estado = cargar(pedido.carpeta)
    consola.linea(f"Informe rehecho: {informe.escribir(estado, carpeta)}")
    return CORRECTO


def _preguntar(pedido: argparse.Namespace, consola: Consola) -> int:
    carpeta, estado = cargar(pedido.carpeta)
    mios = gustos.cargar()
    if pedido.con and pedido.con != mios.voz:
        mios = replace(mios, voz=pedido.con, modelo="")
    if (motor := MOTORES.get(mios.voz)) and motor.hablar:
        print(consola.pintar(motor.llega, "tenue"), file=sys.stderr)
    dicho = ""
    try:
        for ahora in Oraculo(estado, carpeta, mios).responder(" ".join(pedido.pregunta)):
            sys.stdout.write(ahora[len(dicho):])
            sys.stdout.flush()
            dicho = ahora
    except ErrorOraculo as e:
        return _quejarse(e, FALLO)
    finally:
        print()
    return CORRECTO


def _vigilar(pedido: argparse.Namespace, consola: Consola) -> int:
    if pedido.alcance is None:
        vigilados = vigilar.vigilados()
        for v in vigilados:
            detalles = [v.cuando, f"el próximo, {v.proximo}" if v.proximo else "apagado", "falta su fichero de alcance" if not v.alcance.exists() else "", "el último falló" if v.fallo else ""]
            consola.linea(f"  {consola.pintar(limpiar(v.programa, 60), 'fuerte')}  {', '.join(d for d in detalles if d)}\n    {v.alcance}")
        if not vigilados:
            consola.linea(f"No se vigila nada. Para empezar:  {orden_ojo('vigilar', 'acme.txt')}")
        return CORRECTO
    if pedido.dejar:
        quitados = vigilar.apagar(pedido.alcance)
        consola.linea("\n".join(["Ya no se vigila. Se ha quitado:", *(f"  {f}" for f in quitados)]) if quitados else f"No se vigilaba {pedido.alcance}.")
        return CORRECTO
    alcance = _leer_alcance(pedido.alcance)
    try:
        escritos = vigilar.encender(pedido.alcance, pedido.cada, RESULTADOS)
    except SinPermiso:
        raise ErrorUso(SIN_PERMISO.format(ruta=pedido.alcance, orden=orden_ojo("escanear", "--pasivo", pedido.alcance))) from None
    consola.linea(f"Vigilando {alcance.programa or pedido.alcance.stem} {vigilar.CADA[pedido.cada][3]}. Se ha escrito solo esto:")
    for fichero in escritos:
        consola.linea(f"  {fichero}")
    consola.linea(f"Los resultados van a {RESULTADOS} y te avisa en el escritorio{' y donde dice ' + vigilar.WEBHOOK if len(escritos) > 2 else ''} si hay algo nuevo.\nPara dejarlo:  {orden_ojo('vigilar', pedido.alcance, '--dejar')}")
    return CORRECTO


def _traer(pedido: argparse.Namespace, consola: Consola) -> int:
    if pedido.salida and pedido.salida.exists():
        raise ErrorUso(f"{pedido.salida} ya existe y no se pisa: elige otro nombre")
    p = programas.traer(pedido.programa)
    ruta, n = pedido.salida or Path(f"{escaneo.apodo(p.nombre)}.txt"), 1
    while True:
        try:
            with open(ruta, "x", encoding="utf-8", opener=lambda r, modo: os.open(r, modo, 0o600)) as f:
                f.write(p.texto)
            break
        except FileExistsError:
            n += 1
            ruta = Path(f"{escaneo.apodo(p.nombre)}-{n}.txt")
        except OSError as e:
            raise ErrorUso(f"no puedo escribir {ruta}: {e.strerror}") from None
    consola.linea(f"Escrito {ruta}: {p.dentro} dentro y {p.fuera} fuera.")
    for aviso in p.avisos:
        consola.aviso(aviso)
    if p.por_leer:
        consola.aviso(f"Hay {cuenta(len(p.por_leer), 'exclusión escrita', 'exclusiones escritas')} con palabras que tienes que añadir tú. Ábrelo: hasta que lo hagas no se escanea")
    consola.linea(f"Léelo antes de usarlo. Después:  {orden_ojo('escanear', ruta)}")
    return CORRECTO


def _el_fallo(estado: Estado, numero: str) -> Hallazgo:
    try:
        return marcas.buscar(estado, numero)
    except ValueError as e:
        raise ErrorUso(str(e)) from None


def _marcar(pedido: argparse.Namespace, consola: Consola) -> int:
    carpeta, estado = cargar(pedido.carpeta)
    if pedido.numero is None:
        puestas = marcas.leer(carpeta)
        for h in estado.ordenados():
            if m := puestas.get(h.id):
                consola.linea(f"  {h.corto}  {m.estado or 'nota':<9}  {limpiar(h.titulo, 80)}" + (f": {m.nota}" if m.nota else ""))
        if not puestas.keys() & estado.hallazgos.keys():
            consola.linea("Nada marcado en este escaneo.")
        return CORRECTO
    if pedido.estado is None and pedido.nota is None:
        raise ErrorUso("di qué hacer con ese fallo: reportado, falso, nada, o una --nota")
    h = _el_fallo(estado, pedido.numero)
    antes = marcas.leer(carpeta).get(h.id, marcas.Marca())
    puesto = antes.estado if pedido.estado is None else "" if pedido.estado == "nada" else pedido.estado
    nota = "" if pedido.estado == "nada" and pedido.nota is None else antes.nota if pedido.nota is None else pedido.nota
    marcas.poner(carpeta, h.id, puesto, nota)
    consola.linea(f"{h.corto}  {limpiar(h.titulo, 80)}: {puesto or ('con nota' if nota else 'sin marca')}. Informe rehecho: {informe.escribir(estado, carpeta)}")
    return CORRECTO


def _comparar(pedido: argparse.Namespace, consola: Consola) -> int:
    carpeta, despues = cargar(pedido.carpeta)
    otra, antes = cargar(pedido.otra) if pedido.otra else (None, escaneo.anterior(despues, carpeta))
    if antes is None:
        raise ErrorUso("no hay ningún escaneo anterior de ese programa que mirara lo mismo: di con cuál compararlo")
    if antes.inicio > despues.inicio:
        antes, despues, otra, carpeta = despues, antes, carpeta, otra
    if antes.programa != despues.programa:
        consola.aviso(f"Son de programas distintos: {limpiar(antes.programa)} y {limpiar(despues.programa)}")
    c = cambios.comparar(antes, despues)
    consola.linea(f"Del {fecha(antes.inicio)} al {fecha(despues.inicio)}")
    for (titulo, campo), estilo in zip(cambios.FALLOS, ("mal", "bien", "tenue")):
        if hallazgos := getattr(c, campo):
            consola.linea("\n" + consola.pintar(titulo, "fuerte"))
            for h in hallazgos:
                consola.linea(f"  {consola.pintar(f'{SEVERIDAD[h.severidad][0]:<11}', estilo)} {h.corto}  {limpiar(h.titulo, 80)}  {limpiar(h.url or h.activo, 120)}")
    if c.siguen:
        consola.linea(f"\n{'Sigue' if len(c.siguen) == 1 else 'Siguen'} {cuenta(len(c.siguen), 'fallo', 'fallos')} de antes.")
    listas = [(titulo, getattr(c, campo)) for titulo, campo in cambios.COSAS]
    if pedido.otra:
        listas += zip(("Capturas nuevas", "Capturas quitadas", "Capturas cambiadas"), cambios.comparar_fotos(otra, carpeta))
    for titulo, cosas in listas:
        if cosas:
            consola.linea(f"{titulo}: {', '.join(limpiar(x, 120) for x in cosas[:20])}" + (f" y {len(cosas) - 20} más" if len(cosas) > 20 else ""))
    if not (c.nuevos or c.idos or c.sin_mirar or any(cosas for _, cosas in listas)):
        consola.linea("Todo sigue igual.")
    return CORRECTO


def _reporte(pedido: argparse.Namespace, _: Consola) -> int:
    _, estado = cargar(pedido.carpeta)
    sys.stdout.write(reporte(_el_fallo(estado, pedido.numero), estado, pedido.ingles))
    return CORRECTO


def _exportar(pedido: argparse.Namespace, consola: Consola) -> int:
    carpeta, estado = cargar(pedido.carpeta)
    if pedido.salida:
        destino = exp_informe.guardar(estado, pedido.formato, pedido.salida, carpeta)
        consola.linea(f"Exportado ({pedido.formato}): {destino}")
    else:
        sys.stdout.write(exp_informe.exportar(estado, pedido.formato, carpeta))
    return CORRECTO


def _grafo(pedido: argparse.Namespace, consola: Consola) -> int:
    carpeta, estado = cargar(pedido.carpeta)
    destino = pedido.salida or (carpeta / "grafo.html")
    grafo_informe.guardar(estado, destino, carpeta)
    consola.linea(f"Grafo interactivo escrito: {destino}")
    return CORRECTO


def _importar(pedido: argparse.Namespace, consola: Consola) -> int:
    if not pedido.fichero.is_file():
        raise ErrorUso(f"no existe el fichero «{pedido.fichero}»")
    try:
        esquema = importar.importar_fichero(pedido.fichero)
    except ValueError as e:
        raise ErrorUso(f"{pedido.fichero}: {e}") from None
    lineas = [f"{r.metodo} {r.url}" + (f"  ?{','.join(r.parametros)}" if r.parametros else "") for r in esquema.rutas]
    if pedido.salida:
        from .modelo import escribir_privado
        escribir_privado(pedido.salida, "\n".join(lineas) + ("\n" if lineas else ""))
        consola.linea(f"Importado ({esquema.tipo}): {cuenta(len(esquema.rutas), 'ruta', 'rutas')} y {cuenta(len(esquema.hosts), 'host', 'hosts')} -> {pedido.salida}")
    else:
        consola.linea(f"# {esquema.tipo}: {cuenta(len(esquema.rutas), 'ruta', 'rutas')}, hosts: {', '.join(esquema.hosts) or 'ninguno'}")
        for linea in lineas:
            consola.linea(linea)
    return CORRECTO


def _hosts(pedido: argparse.Namespace, consola: Consola) -> int:
    carpeta, estado = cargar(pedido.carpeta)
    texto = hosts.leer()
    if pedido.quitar:
        return _quitar_hosts(estado, texto, pedido.ver, consola)
    alcance = _leer_alcance(carpeta / "alcance.txt")
    plan = hosts.propuesta(estado, alcance, texto)
    if plan.lineas:
        consola.linea(f"Añadiría a {hosts.HOSTS}:")
        for linea in plan.lineas:
            consola.linea(f"  + {linea}")
    if plan.viejas:
        consola.linea(f"Quitaría antes de {hosts.HOSTS}:")
        for linea in plan.viejas:
            consola.linea(f"  - {linea}")
    if plan.estan:
        consola.linea(consola.pintar(f"Ya están bien: {', '.join(plan.estan)}", "tenue"))
    for nombre, ip in plan.chocan:
        consola.linea(consola.pintar(f"{nombre} ya apunta a {ip} en una línea que no es mía: cámbiala tú", "mal"))
    if plan.rechazados:
        limpios = ", ".join(limpiar(r) for r in plan.rechazados)
        consola.linea(consola.pintar(f"No me fío de: {limpios}", "tenue"))
    if not plan.lineas and not plan.viejas:
        consola.linea("Nada que cambiar.")
        return CORRECTO
    if pedido.ver or not sys.stdin.isatty():
        consola.linea("\n".join(["\nPara hacerlo tú:", *(f"  {orden}" for orden in hosts.a_mano(plan, texto))]))
        return CORRECTO
    if not _confirmar_hosts():
        consola.linea("No se ha tocado nada.")
        return CORRECTO
    if error := hosts.poner(plan):
        consola.linea(consola.pintar(error, "mal"))
        return FALLO
    consola.linea(consola.pintar(f"Hecho en {hosts.HOSTS}:", "bien"))
    for linea in hosts.nuestras(hosts.leer(), estado.programa):
        consola.linea(f"  {linea}")
    return CORRECTO


def _quitar_hosts(estado: Estado, texto: str, solo_ver: bool, consola: Consola) -> int:
    lineas = hosts.nuestras(texto, estado.programa)
    if not lineas:
        consola.linea(f"No hay líneas de {limpiar(estado.programa)} en {hosts.HOSTS}.")
        return CORRECTO
    consola.linea(f"Quitaría de {hosts.HOSTS}:")
    for linea in lineas:
        consola.linea(f"  - {linea}")
    if solo_ver or not sys.stdin.isatty():
        consola.linea(f"\nPara hacerlo tú:\n  {shlex.join(hosts.orden_quitar(lineas))}")
        return CORRECTO
    if not _confirmar_hosts():
        consola.linea("No se ha tocado nada.")
        return CORRECTO
    if error := hosts.quitar(lineas):
        consola.linea(consola.pintar(error, "mal"))
        return FALLO
    consola.linea(consola.pintar(f"Quitadas {cuenta(len(lineas), 'línea', 'líneas')} de {hosts.HOSTS}.", "bien"))
    return CORRECTO


def _confirmar_hosts() -> bool:
    try:
        respuesta = input("¿Lo hago? Tu sistema te pedirá la contraseña [s/N] ")
    except EOFError:
        return False
    return respuesta.strip().lower() in ("s", "si", "sí")


def _herramientas(_: argparse.Namespace, consola: Consola) -> int:
    consola.linea("Ninguna es obligatoria: si está instalada, se usa.\n")
    for e in externas.CATALOGO:
        ruta = externas.instalada(e.nombre)
        consola.linea(f"  {consola.pintar(f'{e.nombre:<10}', 'fuerte')} {ruta or consola.pintar('no instalada', 'media')}")
        consola.linea(f"             {e.aporta[0].upper()}{e.aporta[1:]}." + ("" if ruta else f" Sin ella, {e.sin_ella}.\n             {e.web}"))
    return CORRECTO


def _examen(pedido: argparse.Namespace, consola: Consola) -> int:
    with _paradas_ordenadas(), tempfile.TemporaryDirectory(prefix="eyeofgod-") as provisional:
        nota = examen.examinar(pedido.salida or Path(provisional))
    for fallos, marca, estilo in ((nota.cazados, "cazado", "bien"), (nota.escapados, "se escapa", "mal"), (nota.sin_mirar, "sin mirar", "tenue")):
        for fallo in fallos:
            consola.linea(f"  {consola.pintar(f'{marca:<10}', estilo)} {fallo.titulo}" + (f"  (falta {fallo.necesita})" if fallos is nota.sin_mirar else ""))
    for h in nota.falsas:
        consola.linea(f"  {consola.pintar(f'{'falsa':<10}', 'mal')} {h.titulo}  {h.url} {h.parametro}")
    falsas = cuenta(len(nota.falsas), "falsa alarma", "falsas alarmas") if nota.falsas else "ninguna falsa alarma"
    consola.linea(f"\n  {consola.pintar(f'Nota: {len(nota.cazados)} de {len(nota.cazados) + len(nota.escapados)}', 'fuerte')}, {falsas}. {nota.segundos:.0f} s y {cuenta(nota.peticiones, 'petición', 'peticiones')}.")
    if pedido.salida and nota.informe:
        consola.linea(f"  Informe: {nota.informe}")
    return CORRECTO if nota.perfecta else FALLO


def _alcance(pedido: argparse.Namespace, consola: Consola) -> int:
    alcance = _leer_alcance(pedido.fichero)
    if pedido.destinos:
        dentro = [_dentro(alcance, d) for d in pedido.destinos]
        for destino, si in zip(pedido.destinos, dentro):
            consola.linea(f"  {consola.pintar('dentro', 'bien') if si else consola.pintar('fuera ', 'mal')}  {destino}")
        return CORRECTO if all(dentro) else FALLO
    datos = [("Programa", alcance.programa or pedido.fichero.stem), ("Permiso", alcance.autorizacion or "sin declarar: solo se puede usar --pasivo"),
             ("Dentro", "\n".join(r.texto for r in alcance.incluye)), ("Fuera", "\n".join(r.texto for r in alcance.excluye) or "todo lo demás"),
             ("Subdominios", "se buscan bajo " + ", ".join(alcance.raices()) if alcance.raices() else "no se buscan: no hay ningún comodín"),
             ("Ritmo", f"{alcance.ritmo:g} peticiones por segundo como máximo" if alcance.ritmo else f"{RITMO:g} peticiones por segundo si no dices otra cosa"),
             ("Cabeceras", ", ".join(alcance.cabeceras))]
    for nombre, valor in datos:
        for n, linea in enumerate(valor.splitlines()):
            consola.linea(f"  {consola.pintar(f'{nombre if n == 0 else '':<12}', 'tenue')} {linea}")
    _avisar_de_erratas(alcance, consola)
    return CORRECTO


def _avisar_de_erratas(alcance: Alcance, consola: Consola) -> None:
    if inutiles := alcance.sin_efecto():
        lista = ", ".join(inutiles[:8]) + (f" y {len(inutiles) - 8} más" if len(inutiles) > 8 else "")
        consola.aviso(f"Hay exclusiones que no quitan nada de lo de dentro. Mira que no sean una errata: {lista}")


def _dentro(alcance: Alcance, destino: str) -> bool:
    if es_ip(destino):
        return alcance.permite(destino)
    if "/" in destino or destino.startswith("["):
        return alcance.permite_url(destino if "://" in destino else f"https://{destino}")
    host, dos_puntos, puerto = destino.partition(":")
    return (not dos_puntos or puerto.isdecimal()) and alcance.permite(host, int(puerto) if puerto else None)


# ---- preparación -----------------------------------------------------------

def _leer_alcance(ruta: Path) -> Alcance:
    if not ruta.exists() or ruta.is_dir():
        raise ErrorUso(SIN_ALCANCE.format(ruta=ruta, ejemplo=EJEMPLO, orden=orden_ojo("escanear", "acme.txt")))
    try:
        return Alcance.leer(ruta)
    except ErrorAlcance as e:
        raise ErrorUso(f"{ruta}: {e}") from None


def _preparar(ruta: Path, pedido: argparse.Namespace, consola: Consola) -> tuple[Alcance, Opciones, str]:
    alcance = _leer_alcance(ruta)
    _avisar_de_erratas(alcance, consola)
    ritmo = pedido.ritmo or alcance.ritmo or RITMO
    if alcance.ritmo and ritmo > alcance.ritmo:
        consola.aviso(f"{ruta} fija un máximo de {alcance.ritmo:g} peticiones por segundo; se respeta.")
        ritmo = alcance.ritmo
    semillas: list[str] = []
    if pedido.semillas:
        try:
            cargadas = importar.cargar_semillas(pedido.semillas)
        except (ValueError, OSError) as e:
            raise ErrorUso(f"{pedido.semillas}: {e}") from None
        if (pedido.modo or "normal") == "pasivo":
            consola.aviso("--semillas se ignora en --pasivo para no enviar peticiones al objetivo.")
        else:
            semillas = cargadas
    opciones = Opciones(modo=pedido.modo or "normal", ritmo=ritmo, hilos=pedido.hilos, proxy=pedido.proxy or "", resolvers=pedido.resolvers, solo=pedido.solo, sin=pedido.sin,
                        externas=pedido.externas, diccionario=pedido.diccionario or "", oast=pedido.oast, escucha=pedido.escucha or "", puertos=pedido.puertos, formularios=pedido.formularios, tocar=pedido.tocar, cuentas=len(pedido.cuenta), semillas=semillas)
    try:
        escaneo.comprobar(alcance, opciones)
    except SinPermiso:
        raise ErrorUso(SIN_PERMISO.format(ruta=ruta, orden=orden_ojo("escanear", ruta, "--pasivo"))) from None
    return alcance, opciones, alcance.programa or ruta.stem


def _pedir_cuentas(sitios: list[str]) -> list[Cuenta]:
    """La clave se escribe aquí, no en la orden: la orden la ve cualquiera que use el equipo y se queda en el historial."""
    cuentas, a_mano = [], sys.stdin.isatty()

    def leer(pregunta: str, tapado: bool = False) -> str:
        if not a_mano:
            return sys.stdin.readline().rstrip("\r\n")
        try:
            return getpass.getpass(pregunta) if tapado else input(pregunta)
        except EOFError:
            return ""
    for sitio in sitios:
        if not re.match(r"https?://[^/\s]+", sitio):
            raise ErrorUso(f"--cuenta quiere la dirección del sitio, por ejemplo https://acme.example/entrar, y no «{limpiar(sitio, 80)}»")
        if usuario := leer(f"Usuario para {limpiar(sitio, 100)} (vacío, si prefieres pegar la cookie de tu navegador): ").strip():
            cuentas.append(Cuenta(sitio, usuario, leer("Contraseña, que no se guarda: ", tapado=True)))
        elif pegado := leer("Cookie o cabecera, que no se guarda: ", tapado=True).strip():
            cuentas.append(Cuenta(sitio, pegado=pegado))
        else:
            raise ErrorUso(f"no has dado ninguna cuenta para {limpiar(sitio, 100)}")
    return cuentas


# ---- escaneo ---------------------------------------------------------------

def _recorrer(alcance: Alcance, estado: Estado, carpeta: Path, consola: Consola, cuentas: list[Cuenta]) -> int:
    with _paradas_ordenadas():
        terminado = escaneo.recorrer(alcance, estado, carpeta, consola, lambda ctx: consola.portada(__version__, _portada(alcance, estado, ctx.opciones, carpeta)), cuentas)
        _despedida(estado, carpeta, consola)
        return CORRECTO if terminado else INTERRUMPIDO


@contextmanager
def _paradas_ordenadas() -> Iterator[None]:
    """Cerrar la terminal o parar el proceso guarda el trabajo igual que Ctrl+C. Se respeta «nohup»."""
    def interrumpir(numero, _):
        signal.signal(numero, signal.SIG_IGN)
        raise KeyboardInterrupt
    previas = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGHUP)}
    for senal, previa in previas.items():
        if previa != signal.SIG_IGN:
            signal.signal(senal, interrumpir)
    try:
        yield
    finally:
        for senal, previa in previas.items():
            signal.signal(senal, previa)


# ---- lo que se ve ----------------------------------------------------------

def _portada(alcance: Alcance, estado: Estado, opciones: Opciones, carpeta: Path) -> list[tuple[str, str]]:
    reglas = [r.texto for r in alcance.incluye] + [f"!{r.texto}" for r in alcance.excluye]
    pasivo = opciones.modo == "pasivo"
    utiles = [e.nombre for e in externas.CATALOGO if not pasivo or e.nombre == "subfinder"]
    presentes = [n for n in utiles if opciones.externas and externas.instalada(n)]
    ausentes = [n for n in utiles if n not in presentes]
    refuerzos = "; ".join(x for x in (", ".join(presentes), f"sin {', '.join(ausentes)}" if ausentes else "") if x)
    return [("Programa", estado.programa), ("Permiso", alcance.autorizacion or "sin declarar: solo fuentes públicas"),
            ("Alcance", ", ".join(reglas[:6]) + (f" y {len(reglas) - 6} reglas más" if len(reglas) > 6 else "")),
            ("Modo", f"{opciones.modo}, " + ("no envía nada al objetivo" if pasivo else f"{opciones.ritmo:g} peticiones por segundo y host")), ("Refuerzos", refuerzos), ("Carpeta", str(carpeta))]


def _despedida(estado: Estado, carpeta: Path, consola: Consola) -> None:
    estado, _ = marcas.sin_falsos(estado, marcas.leer(carpeta))
    linea, pintar = consola.linea, consola.pintar
    linea()
    linea(" ".join(x for x in (presentacion(estado), comparacion(estado)) if x))
    linea()
    recuento = [(s, sum(h.severidad == s for h in estado.hallazgos.values())) for s in SEVERIDADES]
    linea("  " + "   ".join(pintar(f" {cuenta(n, *SEVERIDAD[s])} ", s) for s, n in recuento if n) if estado.hallazgos else sin_fallos(estado))
    if primeros := [a for a in ordenar(estado) if a.puntos > 0][:EN_PANTALLA]:
        linea()
        linea(pintar("Por dónde empezar", "fuerte"))
        ancho = min(40, max(len(a.host) for a in primeros))
        for n, a in enumerate(primeros, 1):
            linea(f"  {n}. {limpiar(a.host):<{ancho}}  {limpiar(fallos_de(a, 3) or frase(a.senales[:3]).removesuffix('.'), 200)}")
    linea()
    linea(f"{pintar('Informe', 'fuerte')}   {carpeta / 'informe.html'}")
    secretos = carpeta / "secretos.jsonl"
    if secretos.exists():
        linea(f"{pintar('Secretos', 'fuerte')}  {secretos}  (valores completos: no lo compartas)")
    if not estado.fin:
        linea(f"{pintar('El escaneo no terminó.', 'media')} Para seguir:  {orden_ojo('continuar', carpeta)}")
