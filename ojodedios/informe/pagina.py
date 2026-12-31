"""La página del informe. No carga nada de fuera y su política impide ejecutar otra cosa que su propio script."""

from __future__ import annotations

import base64
import hashlib
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from types import MappingProxyType
from urllib.parse import quote

from .. import arte, gustos
from ..gustos import Gustos
from ..marcas import Marca, sin_falsos
from ..modelo import SEVERIDADES, Estado, Hallazgo, cuenta, numero, pasos, tamano
from ..panteon import Dios
from ..prioridad import Activo, ordenar
from .a_mano import busquedas
from .iris import MAXIMO, iris
from .marcado import Seguro, enlace, h
from .pagos import AVISO, se_paga
from .texto import (CONFIANZA, DEJADO, PARA_BORRARLO, PRIMEROS, QUE_HACER, SEVERIDAD, SIN_DNS, avisos, comparacion, duracion, es_de_parametro, fallos_de, ficheros, frase, orden_ojo, ordenes_hosts, por_dentro,
                    presentacion, quien_es, se_puede_cobrar, sin_fallos, titulo_de)

FILAS = 2000
EJEMPLOS = 40
DOMINIOS = 10
FOTOS = 60
FASE = {"hecha": "Hecha", "omitida": "Omitida", "interrumpida": "A medias", "error": "Falló"}
CLASES = {
    "rce": "Ejecución de órdenes", "ssrf": "Peticiones desde el servidor (SSRF)", "lfi": "Lectura de ficheros (LFI)", "ssti": "Inyección en plantillas (SSTI)",
    "sqli": "Inyección SQL", "idor": "Acceso a datos de otros (IDOR)", "redireccion": "Redirección abierta", "xss": "XSS", "depuracion": "Opciones de depuración",
}


@dataclass
class Seccion:
    clave: str
    titulo: str
    cuerpo: list
    total: int | None = None


def pagina(e: Estado, carpeta: Path | str, las_marcas: Mapping[str, Marca] = MappingProxyType({})) -> str:
    e, falsos = sin_falsos(e, las_marcas)
    elegido, activos = gustos.cargar(), ordenar(e)
    primeros = [a for a in activos if a.puntos > 0][:PRIMEROS]
    filas = {base: f"sitio-{n}" for n, base in enumerate(_webs(e)[:FILAS], 1)}
    anclas = {a.host: filas[a.sitios[0]] for a in activos if a.sitios and a.sitios[0] in filas} | {a.host: f"empezar-{n}" for n, a in enumerate(primeros, 1)}
    secciones = [s for s in (_empezar(primeros), _hallazgos(e, falsos, las_marcas), _sitios(e, filas, Path(carpeta)), _nombres(e), _puertos(e), _dentro(e), _pistas(e), _cobertura(e)) if s]

    menu = h("nav", h("a", h("pre", "\n".join(arte.NOMBRE), aria_hidden="true"), href="#inicio", class_="marca", aria_label="Eye of God"),
             h("ul", (h("li", h("a", s.titulo, h("span", numero(s.total)) if s.total else None, href=f"#{s.clave}")) for s in secciones)), aria_label="Secciones")
    cuerpo = h("main", _cabecera(e, activos, anclas, carpeta, elegido),
               (h("section", h("h2", s.titulo), s.cuerpo, id=s.clave) for s in secciones))
    return documento(f"{e.programa}: informe de Eye of God", "pagina", elegido.paleta, menu, cuerpo)


def documento(titulo: str, propio: str, paleta: Dios, *cuerpo: Seguro) -> str:
    """Una página en un solo fichero: el tema común y, encima, el estilo y el programa que se llaman `propio`. No pide nada a la red ni deja que se ejecute otra cosa."""
    estilo, programa = Seguro(_letra() + _recurso("tema.css") + _recurso(f"{propio}.css") + _colores(paleta)), _recurso(f"{propio}.js")
    politica = f"default-src 'none'; style-src {_huella(estilo)}; script-src {_huella(programa)}; img-src data:; font-src data:; base-uri 'none'; form-action 'none'"
    cabeza = h("head", h("meta", charset="utf-8"), h("meta", http_equiv="Content-Security-Policy", content=politica),
               h("meta", name="viewport", content="width=device-width, initial-scale=1"), h("meta", name="referrer", content="no-referrer"),
               h("title", titulo), h("link", rel="icon", href=f"data:image/svg+xml,{quote(_recurso('icono.svg'))}"), h("style", estilo))
    return "<!doctype html>\n" + h("html", cabeza, h("body", cuerpo, h("script", programa)), lang="es")


def _recurso(nombre: str) -> Seguro:
    return Seguro(resources.files(__package__).joinpath(nombre).read_text(encoding="utf-8"))


def _letra() -> str:
    """La de los titulares va dentro: el informe es un solo fichero y no pide nada a nadie."""
    datos = base64.b64encode(resources.files(__package__).joinpath("lapidaria.woff").read_bytes()).decode()
    return f'@font-face {{ font-family: Lapidaria; src: url("data:font/woff;base64,{datos}") format("woff"); font-weight: 400 900; }}\n'


def _colores(paleta: Dios) -> str:
    """Los elegidos. En papel mandan los de imprimir, que son oscuros; el dibujo los lleva siempre, porque su fondo es negro también ahí."""
    return f"@media screen {{ :root {{ {paleta.estilo} }} }}\nfigure svg {{ --tinta: #f1ede2; {paleta.estilo} }}\n"


def _huella(texto: str) -> str:
    return f"'sha256-{base64.b64encode(hashlib.sha256(texto.encode()).digest()).decode()}'"


# ---- cabecera --------------------------------------------------------------

def _cabecera(e: Estado, activos: list[Activo], anclas: dict[str, str], carpeta: Path | str, elegido: Gustos) -> Seguro:
    hallazgos = list(e.hallazgos.values())
    recuento = [(s, sum(x.severidad == s for x in hallazgos)) for s in SEVERIDADES]
    ojo = None
    if activos:
        pie = f"{cuenta(len(activos), 'host', 'hosts')}. Cada fibra es uno: cuanto más interesa, más larga; su color es el de su peor fallo."
        if len(activos) > MAXIMO:
            pie += f" Se dibujan los {MAXIMO} primeros."
        ojo = h("figure", iris(activos, anclas, arte.retrato(elegido.mira)), h("figcaption", pie))
    return h("header", h("div",
        h("h1", e.programa),
        h("p", presentacion(e), " ", comparacion(e)),
        h("ul", (h("li", h("b", numero(n)), " ", SEVERIDAD[s][n != 1], class_=f"sev {s}", data_cero=not n) for s, n in recuento), class_="recuento") if hallazgos else None,
        None if e.fin else h("div", h("p", h("strong", "El escaneo no terminó."), " Este informe es parcial. Para seguir donde se quedó:"),
                             _orden(orden_ojo("continuar", carpeta)), class_="destacado")), ojo, id="inicio")


# ---- piezas ----------------------------------------------------------------

def _orden(texto: str) -> Seguro:
    return h("div", h("pre", h("code", texto)), h("button", "Copiar", type="button", class_="copiar"), class_="orden")


def _nuevo(si) -> Seguro | None:
    return h("span", "Nuevo", class_="nuevo") if si else None


def _tabla(clave: str, columnas: list[str], filas: list[Seguro], fichero: str = "") -> list:
    """Se ordena pulsando la cabecera y se filtra por texto. Las enormes se recortan."""
    aviso = None
    if len(filas) > FILAS:
        aviso = h("p", f"Se muestran {numero(FILAS)} de {numero(len(filas))}. ", "La lista completa está en ", h("code", fichero or "estado.json"), ".")
    filtro = h("label", "Filtrar", h("input", type="search", data_filtra=f"tabla-{clave}"), class_="filtro") if len(filas) > 8 else None
    cabeza = h("thead", h("tr", (h("th", h("button", c, type="button"), scope="col") for c in columnas)))
    return [aviso, filtro, h("div", h("table", cabeza, h("tbody", filas[:FILAS]), id=f"tabla-{clave}"), class_="tabla", tabindex="0", role="region", aria_label=clave)]


def _fila(*celdas, **atributos) -> Seguro:
    return h("tr", (h("td", c) for c in celdas), **atributos)


def _plegable(titulo: str, total: int | str, *contenido) -> Seguro:
    return h("details", h("summary", h("b", titulo), " ", h("span", total if isinstance(total, str) else numero(total), class_="total")), contenido, class_="pista")


# ---- secciones -------------------------------------------------------------

def _empezar(primeros: list[Activo]) -> Seccion | None:
    if not primeros:
        return None
    lista = h("ol", (h("li", h("h3", enlace(a.sitios[0], a.host) if a.sitios else a.host),
                       h("p", f"{fallos_de(a)}.", class_=f"sev {a.severidad}") if a.fallos else None,
                       h("p", frase(a.senales), class_="senales") if a.senales else None, id=f"empezar-{n}") for n, a in enumerate(primeros, 1)), class_="miras")
    return Seccion("empezar", "Por dónde empezar", [lista])


def _hallazgos(e: Estado, falsos: list[Hallazgo], las_marcas: Mapping[str, Marca]) -> Seccion:
    hallazgos, cobrar = e.ordenados(), se_puede_cobrar(e)
    descartados = _plegable("Descartados por ti", len(falsos), (_hallazgo(x, las_marcas.get(x.id)) for x in falsos)) if falsos else None
    if not hallazgos:
        return Seccion("hallazgos", "Hallazgos", [h("p", sin_fallos(e)), descartados])
    presentes = [s for s in SEVERIDADES if any(x.severidad == s for x in hallazgos)]
    filtros = h("div", h("label", "Buscar", h("input", type="search", id="buscar"), class_="filtro"),
                h("fieldset", h("legend", "Severidad"), (h("label", h("input", type="checkbox", checked=True, value=s), h("span", SEVERIDAD[s][0].capitalize(), class_=f"sev {s}")) for s in presentes)),
                h("label", h("input", type="checkbox", id="solo-nuevos"), "Solo lo nuevo") if e.anterior else None, class_="filtros")
    return Seccion("hallazgos", "Hallazgos", [
        h("p", "«Confirmado» es que la herramienta lo demostró. «Probable», que hay indicios fuertes. «Por revisar», que puede ser un falso positivo. Repite cada prueba a mano antes de reportarla."),
        h("p", AVISO) if cobrar else None, filtros, h("div", (_hallazgo(x, las_marcas.get(x.id), cobrar) for x in hallazgos), id="lista-hallazgos"), h("p", "Ningún hallazgo coincide con el filtro.", id="sin-coincidencias", hidden=True), descartados], len(hallazgos))


def _hallazgo(x: Hallazgo, marca: Marca | None = None, cobrar: bool = False) -> Seguro:
    donde, varios = x.url or x.activo, pasos(x.reproducir)
    datos = [("Tu nota", marca.nota if marca else None), ("Dónde", enlace(donde)), ("Parámetro", h("code", x.parametro) if es_de_parametro(x) else None), ("Qué significa", x.descripcion), ("¿Se paga?", ". ".join(se_paga(x)) if cobrar else None), ("Evidencia", h("pre", x.evidencia) if x.evidencia else None),
             ("Cómo repetirlo", [(h("p", f"{QUE_HACER[p.que].format(p.fichero)}:") if p.que != "orden" or len(varios) > 1 else None, _orden(p.con)) for p in varios]),
             ("Arreglo", x.remedio), ("Más información", h("ul", (h("li", enlace(r)) for r in x.referencias)) if x.referencias else None),
             ("Número", [h("code", x.corto), " Para marcarlo o reportarlo: ", h("code", f"eyeofgod marcar CARPETA {x.corto} reportado")])]
    return h("details",
             h("summary", h("span", SEVERIDAD[x.severidad][0].capitalize(), class_=f"sev {x.severidad}"), h("span", h("b", x.titulo), _nuevo(x.nuevo), h("span", marca.estado.capitalize(), class_="marcado") if marca and marca.estado else None, h("code", donde), class_="que"),
               h("span", CONFIANZA[x.confianza], class_="certeza")),
             h("dl", ([h("dt", nombre), h("dd", valor)] for nombre, valor in datos if valor)), id=f"fallo-{x.id}", data_sev=x.severidad, data_nuevo=x.nuevo)


def _webs(e: Estado) -> list[str]:
    return sorted(e.webs, key=lambda b: (bool(e.webs[b].get("clon_de")), bool(e.webs[b]["redirige"]), e.webs[b]["host"], e.webs[b]["puerto"]))


def _fotos(e: Estado, carpeta: Path) -> Seguro | None:
    """Van dentro, como la letra: el informe sigue siendo un solo fichero."""
    figuras = []
    for base in _webs(e):
        foto = carpeta / "fotos" / Path(e.webs[base].get("foto") or "nada").name
        if e.webs[base].get("foto") == f"fotos/{foto.name}" and foto.is_file() and len(figuras) < FOTOS:
            figuras.append(h("figure", h("img", src=f"data:image/jpeg;base64,{base64.b64encode(foto.read_bytes()).decode()}", alt=f"Portada de {base}", loading="lazy", width="640", height="437"), h("figcaption", enlace(e.webs[base]["inicio"], base))))
    return h("details", h("summary", h("b", "Cómo se ven"), " ", h("span", numero(len(figuras)), class_="total")), h("div", figuras, class_="fotos"), class_="pista") if figuras else None


def _sitios(e: Estado, filas: dict[str, str], carpeta: Path) -> Seccion | None:
    if not e.webs:
        return None

    def fila(base: str) -> Seguro:
        w = e.webs[base]
        if w.get("clon_de"):
            titulo = [w["titulo"], h("small", f"Igual que {w['clon_de']}")]
        else:
            titulo = [w["titulo"], h("small", f"Redirige a {w['redirige']}") if w["redirige"] else None]
        tecnologias = ", ".join(f"{t} {v}".strip() for t, v in w["tecnologias"].items())
        delante = ", ".join(dict.fromkeys([*w["cdn"], *w["cortafuegos"]]))
        return _fila([enlace(w["inicio"], base), _nuevo(w.get("nuevo"))], w["estado"], titulo, tecnologias, delante, w["ip"], h("code", w["favicon"]) if w["favicon"] is not None else None, id=filas.get(base))
    return Seccion("sitios", "Sitios web", [
        [h("p", SIN_DNS), map(_orden, ordenes)] if (ordenes := ordenes_hosts(e)) else None,
        _avisar(e),
        h("p", "La huella del icono sirve para buscar más servidores iguales en Shodan con ", h("code", "http.favicon.hash:"), "."),
        _tabla("sitios", ["Sitio", "Estado", "Título", "Tecnología", "Delante", "IP", "Huella del icono"], [fila(b) for b in _webs(e)], "sitios.txt"), _fotos(e, carpeta)], len(e.webs))


def _avisar(e: Estado) -> list | None:
    if not (quienes := avisos(e)):
        return None
    filas = [_fila(enlace(base), [h("span", enlace(c), " ") for c in a["contacto"]], enlace(a["reglas"]) if a["reglas"] else None, a["caduca"]) for base, a in quienes]
    return [h("p", "Estos sitios dicen a quién se avisa de un fallo y con qué reglas. Léelas antes de reportar."), _tabla("avisar", ["Sitio", "A quién", "Reglas", "Vale hasta"], filas)]


def _nombres(e: Estado) -> Seccion | None:
    if not e.subdominios:
        return None
    orden = sorted(e.subdominios, key=lambda n: (not e.subdominios[n]["ips"], n))
    sin_ip = "No resuelve" if e.hecha("dns") else "Sin comprobar"
    filas = [_fila([n, _nuevo(d.get("nuevo"))], ", ".join(d["ips"]) or sin_ip, ", ".join(d["cname"]), ", ".join(d["fuentes"]) + (" (comodín)" if d["comodin"] else ""))
             for n in orden for d in (e.subdominios[n],)]
    return Seccion("nombres", "Nombres", [_tabla("nombres", ["Nombre", "IP", "Apunta a", "Visto en"], filas, "subdominios.txt")], len(filas))


def _puertos(e: Estado) -> Seccion | None:
    filas = []
    for ip, d in e.ips.items():
        red = " ".join(x for x in (f"AS{d['asn']}" if d["asn"] else "", d["organizacion"] or d["proveedor"]) if x)
        nombres = ", ".join(d["nombres"][:4]) + (f" y {len(d['nombres']) - 4} más" if len(d["nombres"]) > 4 else "")
        servicios = [*d["puertos"].items(), *((f"{p}/udp", s) for p, s in d.get("udp", {}).items())]
        filas += [_fila(ip, puerto, s["servicio"], " ".join(x for x in (s["producto"], s["version"]) if x) or s["saludo"], nombres, red) for puerto, s in servicios]
    if not filas:
        return None
    return Seccion("puertos", "Puertos abiertos", [_tabla("puertos", ["IP", "Puerto", "Servicio", "Producto", "Nombres", "Red"], filas)], len(filas))


def _dentro(e: Estado) -> Seccion | None:
    """Lo que cada equipo cuenta de sí mismo, de su gente y de sus carpetas."""
    bloques = []
    for n, (ip, d) in enumerate(por_dentro(e)):
        usuarios, carpetas = d.get("usuarios", {}), d.get("carpetas", [])
        dicho = [(f"{guion}, puerto {puerto}", texto) for puerto, s in d["puertos"].items() for guion, texto in s.get("detalles", {}).items()]
        plegables = [
            _plegable("Usuarios", len(usuarios), _tabla(f"usuarios-{n}", ["Nombre", "Lo que pone de él"], [_fila(*u) for u in usuarios.items()])) if usuarios else None,
            _plegable("Carpetas compartidas", len(carpetas), _tabla(f"carpetas-{n}", ["Carpeta", "Tipo", "Sin cuenta", "Comentario"],
                                                                    [_fila(h("code", c["nombre"]), c["tipo"], c["permiso"], c["comentario"]) for c in carpetas])) if carpetas else None,
            *(_plegable(titulo, len(lineas), h("pre", "\n".join(lineas[:FILAS]))) for titulo, lineas in d.get("apuntes", {}).items()),
            _plegable("Lo que le ha sacado nmap", len(dicho), ([h("h4", titulo), h("pre", texto)] for titulo, texto in dicho)) if dicho else None]
        bloques.append([h("h3", titulo_de(ip, d)), h("p", quien_es(d)) if quien_es(d) else None, h("div", plegables)])
    if e.ficheros:
        filas = [_fila(h("code", f["donde"]), h("span", tamano(f["tamano"]), data_orden=f["tamano"]), f["fecha"], f["motivo"]) for f in ficheros(e)]
        abiertos = [f for f in ficheros(e) if f.get("copia")]
        bloques.append([h("h3", "Ficheros a la vista"), h("p", f"Se señalan por su nombre. {'De los delicados' if abiertos else 'Nadie los ha abierto.'}" + (f", {'uno se ha abierto' if len(abiertos) == 1 else f'{len(abiertos)} se han abierto'}: su copia está en la carpeta «ficheros»." if abiertos else "")),
                        *(_plegable(f["donde"].rpartition("/")[2], tamano(f["tamano"]), h("p", h("code", f["donde"]), f" ({f['motivo']})"), h("pre", f["dentro"] or "No es texto: ábrelo con su programa.")) for f in abiertos), _tabla("ficheros", ["Dónde", "Tamaño", "Fecha", "Por qué mirarlo"], filas)])
    return Seccion("dentro", "Por dentro de cada equipo", bloques) if bloques else None


def _pistas(e: Estado) -> Seccion | None:
    """Lo que no es un fallo pero merece una mirada humana."""
    por_clase = defaultdict(list)
    for p in e.parametros.values():
        for clase in p["clases"]:
            por_clase[clase].append(p)
    pruebas, superficie = [], []
    for clase, titulo in CLASES.items():
        if ps := por_clase[clase]:
            lista = h("ul", (h("li", h("b", p["nombre"]), " en ", "" if p["metodo"] == "GET" else f"{p['metodo']} ", enlace(p["url"])) for p in ps[:EJEMPLOS]))
            pruebas.append(_plegable(titulo, len(ps), lista, h("p", f"Y {cuenta(len(ps) - EJEMPLOS, 'más', 'más')} en ", h("code", "estado.json"), ".") if len(ps) > EJEMPLOS else None))
    if envios := [f for f in e.formularios if f["metodo"] != "GET"]:
        filas = [_fila([enlace(f["accion"]), h("small", "Sube ficheros") if f["fichero"] else None], ", ".join(c["nombre"] for c in f["campos"] if c["nombre"]), enlace(f["pagina"])) for f in envios]
        superficie.append(_plegable("Formularios que envían datos", len(envios), h("p", "Los que pagan, borran o piden una clave no se envían nunca." if e.dejado else "La herramienta no los prueba para no modificar nada."), _tabla("formularios", ["Destino", "Campos", "Página"], filas)))
    if e.rutas:
        filas = [_fila(enlace(r["url"]), r["estado"], [r["titulo"], h("small", f"Redirige a {r['destino']}") if r["destino"] else None], r["tamano"]) for r in e.rutas]
        superficie.append(_plegable("Rutas que nadie enlaza", len(e.rutas), _tabla("rutas", ["Ruta", "Estado", "Título", "Bytes"], filas)))
    if cubos := sorted({(c, base) for base, w in e.webs.items() for c in w.get("cubos", ())}):
        superficie.append(_plegable("Almacenes en la nube", len(cubos), h("p", "Aparecen en el código de los sitios. Suelen ser de otra infraestructura: comprueba que están en el alcance antes de tocarlos."),
                                 h("ul", (h("li", h("code", c), f", en {base}") for c, base in cubos))))
    if se_puede_cobrar(e):
        for dominio in list(e.raices)[:DOMINIOS]:
            hechas = busquedas(dominio)
            superficie.append(_plegable(f"Búsquedas ya escritas de {dominio}", len(hechas), h("p", "Se abren en tu navegador, fuera de la herramienta. Lo que salga puede no estar en tu alcance."), h("ul", (h("li", enlace(url, titulo)) for titulo, url in hechas))))
    bloques = [[h("h3", titulo), h("div", plegables)] for titulo, plegables in (("Parámetros que probar, por tipo de fallo", pruebas), ("Más superficie", superficie)) if plegables]
    return Seccion("pistas", "Pistas para seguir a mano", bloques) if bloques else None


def _cobertura(e: Estado) -> Seccion:
    filas = [_fila(f["titulo"], h("span", FASE.get(f["estado"], f["estado"]), class_=f"fase {f['estado']}"), f["resumen"], duracion(f.get("segundos", 0))) for f in e.fases.values()]
    return Seccion("cobertura", "Qué se comprobó y qué no", [
        _tabla("fases", ["Fase", "Estado", "Resultado", "Duración"], filas) if filas else None,
        [h("h3", DEJADO), h("p", PARA_BORRARLO), _tabla("dejado", ["Página", "Envíos", "Textos"], [_fila(enlace(d["pagina"]), d["envios"], [h("code", t, " ") for t in d["textos"][:6]]) for d in e.dejado])] if e.dejado else None,
        [h("h3", "Lo que quedó sin comprobar"), h("ul", (h("li", n) for n in e.notas), class_="notas")] if e.notas else None])
