"""Lo que el dios sabe decir sin ninguna IA: frases hechas con lo que hay en el escaneo."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Mapping

from ..informe.texto import CONFIANZA, QUE_HACER, SEVERIDAD, fallos_de, ficheros, frase, quien_es, sin_fallos, titulo_de
from ..marcas import Marca, sin_falsos
from ..modelo import SEVERIDADES, Estado, Hallazgo, Paso, cada_orden, cuenta, enumera, limpiar, pasos, tamano
from ..panteon import Dios
from ..prioridad import ordenar

CONSEJOS = {
    "suele llevar contraseñas de Windows (instalación desatendida o directivas)": "Si dice «cpassword», gpp-decrypt la descifra: esa clave es pública.",
    "guarda las cuentas de Windows": "Con SAM y SYSTEM juntos, impacket-secretsdump saca los resúmenes de las contraseñas.",
    "configuración con contraseñas": "Lo que lleve dentro suele valer también en otros servicios del mismo equipo.",
    "clave privada": "Puede abrir una sesión SSH. Si pide una frase, ssh2john la prepara para john.",
    "contraseñas guardadas por el navegador": "Con logins.json y key4.db juntos, firefox_decrypt las enseña.",
    "historial de órdenes": "Busca órdenes con la contraseña escrita al lado.",
    "caja de contraseñas": "No se abre sin su clave. keepass2john la prepara para john o hashcat.",
    "clave privada o certificado con ella": "Un .pfx con clave se prepara con pfx2john. Un .ccache o un .kirbi ya es un pase de Kerberos.",
    "acceso guardado a otro equipo": "Dice adónde se conecta alguien, y a veces con qué clave.",
    "base de datos o copia de seguridad": "Busca la tabla de usuarios.",
    "disco entero de un equipo": "Móntalo solo para leer y busca SAM y SYSTEM.",
    "correo guardado": "readpst lo pasa a texto. Busca contraseñas enviadas por correo.",
    "programa o guion propio, que a veces lleva contraseñas dentro": "Léelo entero: usuarios, rutas y claves.",
    "su nombre habla de contraseñas": "Yo abriría este el primero.",
    "copia de seguridad": "Suele llevar la configuración entera.",
}
GRAVES = ("critica", "alta")


def contestar(e: Estado, las_marcas: Mapping[str, Marca], dios: Dios, pregunta: str) -> str:
    e, _ = sin_falsos(e, las_marcas)
    if not pregunta:
        return f"{dios.saludos[0 if _algo(e) else 1]}\n\n{_resumen(e)}"
    if fallo := _por_numero(e, pregunta):
        return _explicar(fallo)
    llana = unicodedata.normalize("NFD", pregunta.lower()).encode("ascii", "ignore").decode()
    for palabras, contar in _TEMAS:
        if re.search(palabras, llana):
            return contar(e)
    return ("Sin una IA solo sé hablar de lo que he visto. Pregúntame por los CVE, por dónde empezar, los ficheros sospechosos, los usuarios, los equipos, "
            "cómo se arregla, qué quedó sin mirar, o por un fallo con su número. Para hablar de lo que sea, enciende una en Personalizar.")


def _algo(e: Estado) -> bool:
    return any(h.severidad != "info" for h in e.hallazgos.values()) or any(f["motivo"] for f in e.ficheros)


def _por_numero(e: Estado, pregunta: str) -> Hallazgo | None:
    numeros = set(re.findall(r"\b[0-9a-f]{6}\b", pregunta.lower()))
    return next((h for h in e.ordenados() if h.corto in numeros), None)


def _resumen(e: Estado) -> str:
    por_severidad = [cuenta(n, *SEVERIDAD[s]) for s in SEVERIDADES if s != "info" and (n := sum(h.severidad == s for h in e.hallazgos.values()))]
    peores = [h for h in e.ordenados() if h.severidad in GRAVES][:5]
    partes = [f"Fallos por gravedad: {enumera(por_severidad)}." if por_severidad else sin_fallos(e)]
    if peores:
        partes.append("Lo peor:\n" + "\n".join(f"- {limpiar(h.titulo, 160)} ({SEVERIDAD[h.severidad][0]}, {CONFIANZA[h.confianza].lower()}), en {limpiar(h.url or h.activo, 160)}. Número {h.corto}." for h in peores))
    if e.cves:
        partes.append(_cves(e, 3))
    if any(f["motivo"] for f in e.ficheros):
        partes.append(_ficheros(e, 4))
    if primeros := _primeros(e, 1):
        partes.append(f"Yo empezaría por aquí:\n{primeros}")
    return "\n\n".join(partes)


def _explicar(h: Hallazgo) -> str:
    partes = [f"{limpiar(h.titulo, 200)}. Gravedad {SEVERIDAD[h.severidad][0]}, {CONFIANZA[h.confianza].lower()}. Está en {limpiar(h.url or h.activo, 300)}.",
              limpiar(h.descripcion, 900), f"Lo que he visto: {limpiar(h.evidencia, 600)}" if h.evidencia else "",
              "Para verlo con tus ojos:\n" + "\n".join(map(_paso, pasos(h.reproducir))) if h.reproducir else "", f"Para arreglarlo: {limpiar(h.remedio, 600)}" if h.remedio else ""]
    return "\n\n".join(p for p in partes if p)


def _paso(p: Paso) -> str:
    return "\n".join([f"{QUE_HACER[p.que].format(p.fichero)}:", *(f"`{limpiar(x, 900)}`" for x in (cada_orden(p.con) if p.que == "ordenes" else [p.con]))])


def _cves(e: Estado, tope: int = 8) -> str:
    if not e.cves:
        return "No he visto ninguna versión con un CVE conocido. Eso no dice que todo esté al día: hay programas que no enseñan su versión."
    lineas = []
    for p in sorted(e.cves, key=lambda p: (not any(c["explotada"] for c in p["lista"]), -max((c["nota"] for c in p["lista"]), default=0)))[:tope]:
        peor = p["lista"][0]
        fama = [x for x, si in (("ya se usa para atacar", peor["explotada"]), ("hay exploit publicado", peor["exploit"])) if si]
        resto = len(p["lista"]) - 1
        lineas.append(f"- {limpiar(p['producto'], 80)} {limpiar(p['version'], 40)}: {peor['id']}, nota {peor['nota']:g}" + (f", {enumera(fama)}" if fama else "") + f". {limpiar(peor['resumen'], 240).rstrip('.')}."
                      + (f" Y {resto} más." if resto else "") + (" Su distribución puede haberlo arreglado sin cambiar el número." if p.get("paquete") else ""))
    return "Versiones con fallos conocidos:\n" + "\n".join(lineas) + (f"\nY {len(e.cves) - tope} más en el informe." if len(e.cves) > tope else "")


def _ficheros(e: Estado, tope: int = 12) -> str:
    malos = [f for f in ficheros(e) if f["motivo"]]
    if not malos:
        return f"He visto {cuenta(len(e.ficheros), 'fichero', 'ficheros')} y ninguno me da que pensar por su nombre." if e.ficheros else "No he visto ficheros en ninguna carpeta compartida."
    lineas = [f"- {limpiar(f['donde'], 200)} ({tamano(f['tamano'])}): {f['motivo']}. {CONSEJOS.get(f['motivo'], 'Ábrelo y mira si guarda algo.')}"
              + (f" Tienes una copia en {f['copia']}." if f.get("copia") else "") for f in malos[:tope]]
    return "Ficheros que me dan que pensar:\n" + "\n".join(lineas) + (f"\nY {len(malos) - tope} más en el informe." if len(malos) > tope else "")


def _primeros(e: Estado, tope: int = 5) -> str:
    return "\n".join(f"{n}. {limpiar(a.host, 120)}: {limpiar(' '.join(x for x in (frase([fallos_de(a)] if a.fallos else []), frase(a.senales)) if x), 400)}"
                     for n, a in enumerate([a for a in ordenar(e) if a.puntos > 0][:tope], 1))


def _gente(e: Estado) -> str:
    lineas = [f"- {titulo_de(ip, d)}: {cuenta(len(d['usuarios']), 'usuario', 'usuarios')}" for ip, d in e.ips.items() if d.get("usuarios")]
    claves = [h for h in e.ordenados() if h.tipo in ("posible-contrasena", "secreto-expuesto", "kerberos-sin-comprobar")]
    partes = ["Usuarios que he visto:\n" + "\n".join(lineas) if lineas else "No he podido sacar ningún usuario.",
              "Contraseñas o claves a la vista:\n" + "\n".join(f"- {limpiar(h.titulo, 160)}, en {limpiar(h.url or h.activo, 160)}. Número {h.corto}." for h in claves[:10]) + "\nCompletas, solo en secretos.jsonl, dentro de la carpeta del escaneo." if claves else "No he visto ninguna contraseña."]
    return "\n\n".join(partes)


def _equipos(e: Estado) -> str:
    lineas = [f"- {titulo_de(ip, d)}: {quien_es(d)} " + ", ".join(" ".join(x for x in (n, limpiar(p["servicio"], 30), limpiar(p["producto"], 40), limpiar(p["version"], 30)) if x) for n, p in [*d["puertos"].items()][:15])
              for ip, d in [*e.ips.items()][:12] if d["puertos"] or d.get("equipo")]
    return "Equipos y puertos:\n" + "\n".join(lineas).replace(":  ", ": ") if lineas else "No he visto ningún puerto abierto."


def _arreglos(e: Estado) -> str:
    vistos = {h.titulo: h.remedio for h in e.ordenados() if h.remedio and h.severidad != "info"}
    return "Por orden de prisa:\n" + "\n".join(f"- {limpiar(t, 140)}: {limpiar(r, 300)}" for t, r in [*vistos.items()][:8]) if vistos else "No hay nada que arreglar en lo que he visto."


def _pendiente(e: Estado) -> str:
    return "Esto quedó sin comprobar:\n" + "\n".join(f"- {limpiar(n, 300)}" for n in e.notas[:15]) if e.notas else "No me consta nada a medias."


_TEMAS: tuple[tuple[str, Callable[[Estado], str]], ...] = (
    (r"sin (?:mirar|comprobar|ver)|pendiente|a medias|quedo|falto", _pendiente),
    (r"arregl|solucion|remedi|parche", _arreglos),
    (r"usuari|contrase|credencial|\bclaves?\b|\bhash", _gente),
    (r"fichero|archivo|documento|carpeta|sospechos", _ficheros),
    (r"\bcve|version|vulnerab|exploit", _cves),
    (r"empie|empez|primero|priorid|por donde|atac", lambda e: _primeros(e) or sin_fallos(e)),
    (r"equipo|maquina|puerto|servicio|windows|\bred\b|servidor", _equipos),
    (r"resum|visto|encontr|cuentame|que hay|que tal|fallo", _resumen),
)
