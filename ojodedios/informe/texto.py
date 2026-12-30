"""Formatos en español y copia del informe en Markdown, lista para notas o para redactar un reporte."""

from __future__ import annotations

import re
import shlex
import shutil
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from types import MappingProxyType
from urllib.parse import parse_qs, urlsplit

from ..alcance import es_privada, situar
from ..dns import hosts_del_sistema
from ..marcas import Marca, sin_falsos
from ..modelo import AQUI, SEVERIDADES, Estado, Hallazgo, cuenta, enumera, limpiar, numero, pasos, reloj, sin_controles, tamano
from ..prioridad import Activo, ordenar
from .pagos import AVISO, se_paga

MESES = ("enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto", "septiembre", "octubre", "noviembre", "diciembre")
SEVERIDAD = {"critica": ("crítica", "críticas"), "alta": ("alta", "altas"), "media": ("media", "medias"), "baja": ("baja", "bajas"), "info": ("informativa", "informativas")}
CONFIANZA = {"confirmada": "Confirmado", "probable": "Probable", "revisar": "Por revisar"}
PRIMEROS = 12
EN_TEXTO = 200  # líneas de cada lista en la copia en Markdown
SIN_DNS = "Hay sitios cuyo nombre no está en el DNS. Para abrirlos en tu navegador y repetir las pruebas, añádelos a tu /etc/hosts:"
PROGRAMA = Path(__file__).resolve().parents[2] / "eyeofgod"

DEJADO = "Lo que se ha dejado en el sitio"
PARA_BORRARLO = "Son los formularios que se enviaron con datos de prueba. Todos los textos empiezan por «ojo» o lo llevan dentro: así quien lleve el sitio puede encontrarlos y borrarlos."


def fecha(iso: str) -> str:
    try:
        f = datetime.fromisoformat(iso)
    except ValueError:
        return iso
    return f"{f.day} de {MESES[f.month - 1]} de {f.year}, {f:%H:%M}"


def duracion(segundos: float) -> str:
    if segundos < 1:
        return "menos de 1 s"
    if segundos < 60:
        return f"{segundos:.0f} s"
    horas, minutos = divmod(int(segundos // 60), 60)
    return " ".join(x for x in (f"{horas} h" if horas else "", f"{minutos} min" if minutos else "") if x)


def frase(partes: list[str]) -> str:
    texto = ", ".join(partes)
    return texto[:1].upper() + texto[1:] + "." if texto else ""


def orden_ojo(*argumentos: object) -> str:
    """Una orden que funciona al pegarla, aunque haya espacios en las rutas o el programa no esté en el PATH."""
    instalado = shutil.which(PROGRAMA.name)
    nombre = PROGRAMA.name if instalado and Path(instalado).resolve() == PROGRAMA else str(PROGRAMA)
    return shlex.join([nombre, *map(str, argumentos)])


def presentacion(e: Estado) -> str:
    """Qué escaneo es este, en una frase."""
    tiempo = duracion(sum(f.get("segundos", 0) for f in e.fases.values()))
    trafico = f"e hizo {cuenta(e.peticiones, 'petición web', 'peticiones web')}" if e.peticiones else "y no hizo peticiones web al objetivo"
    ajeno = f", sin contar las de {enumera(e.externas)}" if e.externas else ""
    return f"Escaneo {e.opciones.get('modo', 'normal')} del {fecha(e.inicio)}. Duró {tiempo} {trafico}{ajeno}."


def nadie_contesta(e: Estado) -> bool:
    """Se buscó en todas partes y no había nada escuchando."""
    return e.hecha("web") and not e.webs and not any(d["puertos"] or d.get("udp") for d in e.ips.values())


def sin_fallos(e: Estado) -> str:
    """Qué significa que la lista de hallazgos esté vacía."""
    if e.opciones.get("modo") == "pasivo" or e.fin and set(e.fases) == {"pasivo"}:
        return "Un escaneo pasivo no busca fallos: solo reúne lo que las fuentes públicas saben del objetivo."
    if not e.fin and not e.hecha("vulns"):
        return "El escaneo se paró antes de buscar fallos."
    if nadie_contesta(e):
        return ("No se encontró ningún puerto abierto ni ningún sitio web, así que no hubo dónde buscar fallos. "
                "Esto no dice que el objetivo sea seguro: comprueba que está encendido y que llegas a él.")
    return "No se detectó ningún fallo. No quiere decir que no los haya: mira las pistas y lo que quedó sin comprobar."


def se_puede_cobrar(e: Estado) -> bool:
    """En una red de casa o en un laboratorio no hay programa de recompensas que valga."""
    return any(not es_privada(ip) for ip in (*e.ips, *(w["ip"] for w in e.webs.values())) if ip)


def avisos(e: Estado) -> list[tuple[str, dict]]:
    """Los sitios que dicen a quién se avisa. Los que dicen lo mismo, juntos: suelen compartir el fichero."""
    vistos: dict[str, tuple[str, dict]] = {}
    for base, w in e.webs.items():
        if a := w.get("avisar"):
            vistos.setdefault(repr(a), (base, a))
    return list(vistos.values())


def nombres_vivos(e: Estado) -> list[str]:
    """Los nombres que resuelven o, si aún no se ha preguntado al DNS, todos."""
    return sorted(n for n, d in e.subdominios.items() if d["ips"] or not e.hecha("dns"))


def ordenes_hosts(e: Estado) -> list[str]:
    """Una por IP, para poder abrir en este equipo los sitios cuyo nombre no está en el DNS."""
    sabidos, por_ip = hosts_del_sistema(), {}
    for host in sorted({w["host"] for w in e.webs.values()}):
        if (ip := situar(e.virtuales, host)) and ip not in sabidos.get(host, []):
            por_ip.setdefault(ip, []).append(host)
    return [f"echo {shlex.quote(' '.join([ip, *hosts]))} | sudo tee -a /etc/hosts" for ip, hosts in por_ip.items()]


def por_dentro(e: Estado) -> list[tuple[str, dict]]:
    """Los equipos que cuentan algo de sí mismos a quien les pregunta."""
    return [(ip, d) for ip, d in e.ips.items() if quien_es(d) or any(d.get(c) for c in ("usuarios", "carpetas", "apuntes")) or any(p.get("detalles") for p in d["puertos"].values())]


def quien_es(d: dict) -> str:
    q = d.get("equipo", {})
    partes = [q.get("sistema", ""), f"dominio {q['dominio']}" if q.get("dominio") else ""]
    if abs(q.get("desfase", 0)) > 300:
        partes.append(f"{reloj(q['desfase'])}. Kerberos no deja entrar con más de 5 minutos de diferencia: pon tu reloj a su hora antes de usarlo")
    return ". ".join(p[0].upper() + p[1:] for p in partes if p) + "." if any(partes) else ""


def titulo_de(ip: str, d: dict) -> str:
    return f"{ip}, {d['equipo']['nombre']}" if d.get("equipo", {}).get("nombre") else ip


def ficheros(e: Estado) -> list[dict]:
    """Primero los que dan que pensar."""
    return sorted(e.ficheros, key=lambda f: (not f["motivo"], f["donde"]))


def comparacion(e: Estado) -> str:
    if not e.anterior:
        return ""
    hallazgos = sum(h.nuevo for h in e.hallazgos.values())
    nombres = sum(bool(d.get("nuevo")) for d in e.subdominios.values())
    cambios = [cuenta(n, *formas) for n, formas in ((hallazgos, ("hallazgo nuevo", "hallazgos nuevos")), (nombres, ("nombre nuevo", "nombres nuevos"))) if n]
    return f"Desde el escaneo del {fecha(e.anterior)}: {' y '.join(cambios) or 'nada nuevo'}."


def es_de_parametro(h: Hallazgo) -> bool:
    """`parametro` también guarda huellas y versiones; solo se enseña si está en la URL."""
    return AQUI in h.parametro or bool(h.parametro) and h.parametro in parse_qs(urlsplit(h.url).query, keep_blank_values=True)


def fallos_de(a: Activo, maximo: int = 4) -> str:
    resto = len(a.fallos) - maximo
    return "; ".join(a.fallos[:maximo]) + (f"; y {resto} más" if resto > 0 else "")


# ---- Markdown --------------------------------------------------------------

def _plano(texto: str) -> str:
    return re.sub(r"([\\`*_\[\]<>|#])", r"\\\1", limpiar(texto, 2000))


# Cómo se dice cada paso para repetir un fallo. En el hueco va el nombre del fichero
QUE_HACER = {"orden": "Ejecuta esta orden en una terminal", "ordenes": "Ejecuta estas órdenes en una terminal, una detrás de otra", "abre": "Abre esta dirección en un navegador", "abre-dentro": "Entra con una cuenta tuya y, en ese mismo navegador, abre esta dirección", "consola": "Escribe esto en la consola de esa página (tecla F12)",
             "sube": "Sube ahí un fichero llamado {} con este contenido"}


def _valla(texto: str, minimo: int) -> str:
    """Más comillas graves que las que haya dentro, para que el contenido no pueda cerrarlas."""
    return "`" * max(minimo, 1 + max((len(m) for m in re.findall("`+", texto)), default=0))


def _codigo(texto: str) -> str:
    texto = limpiar(texto, 2000)
    valla = _valla(texto, 1)
    aire = " " if len(valla) > 1 else ""
    return f"{valla}{aire}{texto}{aire}{valla}"


def _bloque(texto: str, lenguaje: str) -> str:
    texto = sin_controles(texto).strip("\n")
    valla = _valla(texto, 3)
    return f"{valla}{lenguaje}\n{texto}\n{valla}"


def markdown(e: Estado, las_marcas: Mapping[str, Marca] = MappingProxyType({})) -> str:
    e, falsos = sin_falsos(e, las_marcas)
    hallazgos = e.ordenados()
    partes = [f"# {_plano(e.programa)}: informe de Eye of God", presentacion(e), comparacion(e)]
    if hallazgos:
        filas = [f"| {SEVERIDAD[s][0].capitalize()} | {n} |" for s in SEVERIDADES if (n := sum(h.severidad == s for h in hallazgos))]
        partes.append("\n".join(["| Severidad | Hallazgos |", "|---|---|", *filas]))
    primeros = [a for a in ordenar(e) if a.puntos > 0][:PRIMEROS]
    if primeros:
        partes += ["## Por dónde empezar", "\n".join(f"{n}. **{_plano(a.host)}**: {_plano(' '.join(x for x in (frase([fallos_de(a)] if a.fallos else []), frase(a.senales)) if x))}" for n, a in enumerate(primeros, 1))]
    if ordenes := ordenes_hosts(e):
        partes += ["## Para abrir estos sitios", _plano(SIN_DNS), _bloque("\n".join(ordenes), "sh")]
    if quienes := avisos(e):
        partes += ["## A quién se avisa", "\n".join(f"- {_plano(base)}: {_plano(enumera(a['contacto']))}" + (f". Sus reglas: {_codigo(a['reglas'])}" if a["reglas"] else "") for base, a in quienes)]
    cobrar = se_puede_cobrar(e)
    partes += ["## Hallazgos", AVISO if cobrar and hallazgos else "", *([_hallazgo(n, h, las_marcas.get(h.id), cobrar) for n, h in enumerate(hallazgos, 1)] or [sin_fallos(e)])]
    partes += _equipos(e)
    if falsos:
        partes += ["## Descartados por ti", "\n".join(f"- {h.corto} {_plano(h.titulo)}, {_codigo(h.url or h.activo)}" + (f": {_plano(nota)}" if (nota := las_marcas[h.id].nota) else "") for h in falsos)]
    if e.dejado:
        partes += [f"## {DEJADO}", PARA_BORRARLO, "\n".join(f"- {_plano(d['pagina'])}: {cuenta(d['envios'], 'envío', 'envíos')}" + (f", por ejemplo {_codigo(d['textos'][0])}" if d["textos"] else "") for d in e.dejado)]
    if e.notas:
        partes += ["## Lo que quedó sin comprobar", "\n".join(f"- {_plano(n)}" for n in e.notas)]
    return "\n\n".join(p for p in partes if p) + "\n"


def _equipos(e: Estado) -> list[str]:
    partes = []
    for ip, d in por_dentro(e):
        lineas = [f"- {_plano(u)}: {_plano(nota)}" if nota else f"- {_plano(u)}" for u, nota in [*d.get("usuarios", {}).items()][:EN_TEXTO]]
        carpetas = [f"- {_plano(c['nombre'])} ({c['tipo']}, {_plano(c['permiso'])})" + (f": {_plano(c['comentario'])}" if c["comentario"] else "") for c in d.get("carpetas", [])]
        partes += [f"### {_plano(titulo_de(ip, d))}", _plano(quien_es(d))]
        partes += ["Usuarios:", "\n".join(lineas)] if lineas else []
        partes += ["Carpetas:", "\n".join(carpetas)] if carpetas else []
        for titulo, apuntes in d.get("apuntes", {}).items():
            partes += [f"{_plano(titulo)}:", _bloque("\n".join(apuntes[:EN_TEXTO]), "text")]
    if vistos := ficheros(e):
        partes += ["### Ficheros a la vista", "\n".join(f"- {_codigo(f['donde'])} ({tamano(f['tamano'])})" + (f": {_plano(f['motivo'])}" if f["motivo"] else "") for f in vistos[:EN_TEXTO])]
        partes += [f"Y {numero(len(vistos) - EN_TEXTO)} más en estado.json."] if len(vistos) > EN_TEXTO else []
    return ["## Por dentro de cada equipo", *partes] if partes else []


def _hallazgo(n: int, h: Hallazgo, marca: Marca | None = None, cobrar: bool = False) -> str:
    datos = [f"- Número: {h.corto}", f"- Dónde: {_codigo(h.url or h.activo)}"]
    if marca and marca.estado:
        datos.insert(0, f"- **{marca.estado.capitalize()}**")
    if marca and marca.nota:
        datos.append(f"- Tu nota: {_plano(marca.nota)}")
    if es_de_parametro(h):
        datos.append(f"- Parámetro: {_codigo(h.parametro)}")
    datos.append(f"- Certeza: {CONFIANZA[h.confianza].lower()}")
    if cobrar:
        datos.append("- ¿Se paga?: " + ". ".join(se_paga(h)))
    partes = [f"### {n}. {_plano(h.titulo)} ({SEVERIDAD[h.severidad][0]}{', nuevo' if h.nuevo else ''})", "\n".join(datos)]
    if h.descripcion:
        partes.append(_plano(h.descripcion))
    if h.evidencia:
        partes += ["Evidencia:", _bloque(h.evidencia, "text")]
    if h.reproducir:
        partes += ["Cómo repetirlo:", *(x for p in pasos(h.reproducir) for x in (f"{QUE_HACER[p.que].format(_codigo(p.fichero))}:", _bloque(p.con, "sh" if p.que in ("orden", "ordenes") else "")))]
    if h.remedio:
        partes.append(f"Arreglo: {_plano(h.remedio)}")
    if h.referencias:
        partes.append("\n".join(f"- {_codigo(r)}" for r in h.referencias))
    return "\n\n".join(partes)
