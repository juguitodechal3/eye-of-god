"""Lo que escribe nuclei, contado para que se entienda: qué es, por qué importa, qué se vio y qué mirar después."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass

from ..modelo import enmascarar, limpiar
from .claves import contrasenas, tapar
from .js import secretos

DICE = "La plantilla lo cuenta así, en inglés: "  # lo que va detrás no es nuestro
MIRAR = "Qué mirar ahora: "
_DE_CLAVES = {"token", "tokens", "keys", "secret", "secrets", "credential", "credentials", "creds", "password"}
_CLAVE = r"(?:pass(?:w|p|_|\b)|pwd|contrase|clave|secret|token|cred|session|auth(?!ors?\b)|key(?!cloak|word|board|note))"
_TITULO_DE_CLAVES = re.compile(r"(?i)passw|\bpwd|secret|credential|token|\bkeys?\b|contrase")
_CAMPO_DE_CLAVE = re.compile(rf"(?i){_CLAVE}")
_CLAVE_DELANTE = re.compile(rf"(?i){_CLAVE}[\w.-]{{0,20}}[^\w]{{1,8}}(?:(?:basic|bearer)[ \t]{{1,3}})?$")
_CLAVE_CON_NOMBRE = re.compile(rf"""(?i){_CLAVE}[\w.-]{{0,30}}["']?[ \t]{{0,5}}(?:=>|[:=])[ \t]{{0,5}}["']?(?:(?:basic|bearer)[ \t]{{1,3}})?((?!https?://|(?:true|false|null|none)\b)[^\s"'<>,;]{{4,500}})""")
_DE_UN_PROGRAMA = re.compile(r"(?i)\b(?:panel|login|version|plugin|theme|manager|reset)\b")
_SOLO_RECONOCE = re.compile(rf"(?i)\bdetect(?:ion|ed|or)?\b|{_DE_UN_PROGRAMA.pattern[4:]}")
_NUMERO_DE_VERSION = re.compile(r"v?\d{1,6}(?:\.\d{1,6}){1,4}[\w-]{0,12}")
LARGO_LEIDO = 20_000  # con más, buscar claves dentro se haría eterno
LEIDOS = 40


@dataclass(frozen=True)
class Clase:
    etiquetas: frozenset[str]
    nombre: re.Pattern | None  # lo que dice el título de la plantilla acierta más que sus etiquetas
    es: str
    mirar: str
    arreglo: str
    seria: bool = False  # aunque nuclei lo dé como dato, puede ser un fallo
    sin_cve: bool = False  # en un CVE, esa palabra quiere decir otra cosa


def _clase(etiquetas: str, nombre: str, es: str, mirar: str, arreglo: str, seria: bool = False, sin_cve: bool = False) -> Clase:
    return Clase(frozenset(etiquetas.split()), re.compile(f"(?i){nombre}") if nombre else None, es, mirar, arreglo, seria, sin_cve)


# Los que solo son un dato. La primera que encaje gana.
_DATOS = (
    _clase("swagger openapi redoc graphql wsdl", "", "La documentación de una API está a la vista: dice qué direcciones tiene y qué datos piden.",
           "abre esa página y busca direcciones que contesten sin haber entrado.", "Si la API no es pública, pide una cuenta para ver su documentación."),
    _clase("panel login", "", "Aquí hay una página para entrar a administrar algo.", "mira qué programa es y qué versión tiene, y si hay fallos conocidos de esa versión.",
           "Deja la administración solo para la red de dentro o detrás de una VPN."),
    _clase("exposure config files logs backup debug disclosure", "", "Hay un fichero o una página a la vista que suele ser de uso interno.", "ábrelo y mira si cuenta algo que no debería: rutas, nombres, correos o claves.",
           "Quítalo del servidor web o pide una cuenta para verlo."),
    _clase("tech detect detection", "", "Dice qué programa usa el sitio.", "averigua su versión y busca si tiene fallos conocidos.", "Quita de las respuestas el nombre y la versión de los programas."),
    _clase("misconfig", "", "Hay un ajuste que conviene revisar.", "comprueba si ese ajuste es a propósito.", "Revisa ese ajuste del servidor."),
)
_DATO = _clase("", "", "Es un detalle del sitio que nuclei reconoce.", "mira si te da una pista sobre qué programa hay detrás.", "")
# Los que sí son un fallo. Van de lo que más se puede hacer con ellos a lo que menos.
_FALLOS = (
    _clase("malware ransomware defacement", r"^(?!.*(?:security|scan|plugin)).*(?:malware|ransomware|defaced|webshell)", "Hay rastros de que alguien ya ha entrado y ha dejado algo suyo.", "abre la dirección y mira qué han dejado y desde cuándo.",
           "Trata el servidor como tomado: apártalo de la red, cambia sus claves y vuelve a instalarlo desde una copia limpia.", True),
    _clase("", r"^(?!.*account).*\btakeover\b", "Ese nombre apunta a un servicio que ya no es de nadie: quien lo pida se queda con él.", "comprueba a qué servicio apunta el nombre y si sigue libre, sin quedártelo.", "Borra ese registro del DNS o vuelve a crear el servicio.", True, True),
    _clase("rce ssti deserialization code-injection", r"remote code|(?:code|command) (?:execution|injection)|\brce\b|template injection|deserialization|object injection|\bognl\b",
           "Quien lo aproveche puede ejecutar órdenes en el servidor, que es lo peor que puede pasar.", "comprueba la versión del programa y lee las referencias, que dicen a cuáles afecta.", "Actualiza el programa cuanto antes y, mientras, no lo dejes a la vista.", True),
    _clase("sqli", r"\bsql ?injection|\bsqli\b", "Se pueden colar órdenes en la base de datos, y con ellas leer o cambiar lo que guarda.", "repite la petición con un valor normal y con el de la prueba, y compara las respuestas.", "Actualiza el programa. Si es tuyo, usa consultas con parámetros.", True),
    _clase("file-upload fileupload", r"file upload", "Se pueden subir ficheros sin permiso, y quizá alguno que el servidor ejecute.", "mira qué clase de ficheros acepta y dónde quedan.", "Actualiza el programa, y no dejes que se ejecute nada en la carpeta de lo subido.", True),
    _clase("lfi traversal xxe", r"(?:path|directory) traversal|local file|file (?:read|inclusion)|\blfi\b|\bxxe\b|xml external", "Se pueden leer ficheros del servidor que no son públicos.",
           "repite la petición y mira si la respuesta trae el fichero de verdad.", "Actualiza el programa. Si es tuyo, no uses en una ruta lo que manda la persona.", True),
    _clase("ssrf", r"server[- ]side request|\bssrf\b", "Se puede hacer que el servidor visite otras direcciones, también las de su red interna.", "mira si contesta distinto según la dirección que se le da.", "Actualiza el programa y permite solo los destinos que hagan falta.", True),
    _clase("auth-bypass default-login", r"auth\w{0,12} bypass|default (?:login|credential|password)", "Se puede entrar sin la contraseña que debería hacer falta.", "ábrelo sin haber entrado y mira qué se puede ver o cambiar.", "Actualiza el programa y cambia las contraseñas que traiga de fábrica.", True),
    _clase("backdoor", r"backdoor", "Hay una entrada oculta: la dejó el fabricante o alguien que ya ha entrado, y quien la conozca puede usarla.", "lee las referencias: dicen de dónde sale y a qué versiones afecta.", "Actualiza el programa. Si la entrada no es suya, trata el servidor como tomado.", True),
    _clase("privesc priv-esc privilege-escalation idor", r"privilege escalation|account takeover|\bidor\b", "Alguien puede llegar a cuentas, datos o permisos que no son suyos.", "lee las referencias: dicen con qué cuenta se parte y hasta dónde se llega.", "Actualiza el programa.", True),
    _clase("xss", r"cross[- ]site scripting|\bxss\b", "Se puede colar código en la página, que se ejecuta en el navegador de quien la abra.", "abre la dirección en un navegador y mira si el código se ejecuta.", "Actualiza el programa. Si es tuyo, escapa lo que escribe la persona."),
    _clase("redirect open-redirect", r"open redirect", "Un enlace de este sitio puede mandar a cualquier otro: sirve para engañar a la gente.", "abre la dirección y mira si acaba en otro sitio.", "Permite solo los destinos que conozcas."),
    _clase("host-header", r"host header", "El sitio se fía del nombre que le manda quien lo visita, y con eso se pueden falsear sus enlaces.", "cambia la cabecera Host y mira si ese nombre sale en la respuesta.", "Usa siempre el nombre escrito en la configuración, no el que llega."),
    _clase("dos", r"denial[- ]of[- ]service", "Se puede dejar el programa sin servicio.", "comprueba solo la versión: probarlo lo tumbaría.", "Actualiza el programa."),
    _clase("enum user-enum enumeration", r"enumeration", "Se puede averiguar qué cuentas existen.", "mira si contesta distinto a una cuenta que existe y a una inventada.", "Contesta siempre lo mismo, exista o no la cuenta."),
    _clase(" ".join(sorted(_DE_CLAVES)), r"(?:secrets?|credentials?|passwords?|tokens?)\b|\b(?:api|private|access|server|app|pem) keys?\b", "Puede que haya una clave o una contraseña a la vista de cualquiera.", "mira de qué servicio es y si sigue en uso, sin usarla.",
           "Si es de verdad, cámbiala ya: quitarla de la página no basta.", True),
    _clase("swagger openapi redoc graphql wsdl", "", "La documentación o la consola de una API está abierta a cualquiera.", "busca en ella direcciones que contesten sin haber entrado.", "Pide una cuenta para llegar a ella."),
    _clase("exposure config files logs backup debug disclosure info-leak fpd", r"(?:information|data|path) (?:disclosure|exposure|leak)|\bexposure\b", "Se ven datos o ficheros que deberían ser internos.", "abre la dirección y mira qué cuenta de verdad: rutas, nombres, correos o claves.", "Quítalo del servidor web o pide una cuenta para verlo."),
    _clase("unauth", "", "Se llega sin contraseña a algo que quizá debería pedirla.", "ábrelo sin haber entrado y mira qué se puede ver o cambiar.", "Exige una cuenta para llegar ahí.", True, True),
    _clase("misconfig", "", "El servidor tiene un ajuste peligroso.", "comprueba si ese ajuste es a propósito y hasta dónde deja llegar.", "Corrige ese ajuste."),
    _clase("panel login", "", "Una página de administración está al alcance de cualquiera.", "mira qué programa y qué versión es, y si hay fallos conocidos.", "Deja la administración solo para la red de dentro o detrás de una VPN."),
    _clase("tech detect detection eol", "", "Usa un programa o una versión que da problemas.", "comprueba la versión que tiene instalada.", "Actualízalo a una versión con soporte."),
)
_FALLO = _clase("", "", "nuclei reconoce aquí un fallo que otros ya han descrito.", "repite la petición y compara la respuesta con lo que dicen las referencias.", "Actualiza el programa o corrige lo que señalan las referencias.")


@dataclass(frozen=True)
class Explicado:
    descripcion: str
    remedio: str
    evidencia: str
    leido: str  # con lo que se sabe si dos resultados dicen lo mismo
    claves: tuple[str, ...]  # enteras: solo para el fichero de secretos


def explicar(r: dict, severidad: str) -> Explicado:
    info, cve = _dic(r.get("info")), _cves(r)
    leido, claves = _leido(r)
    clase, es_dato = _que_es(r, severidad, bool(cve))
    if es_dato and claves:
        clase, es_dato = next(c for c in _FALLOS if _es_de_claves(c)), False
    producto = limpiar(_texto(_dic(info.get("metadata")).get("product")).replace("_", " "), 60)
    aviso = ""
    if severidad == "info":
        aviso = "nuclei lo da como un dato, no como un fallo." if es_dato else "nuclei no lo da por grave, pero puede ser un fallo: compruébalo."
    suyo = " ".join(t for t in (_texto(info.get("description")), _texto(info.get("impact"))) if t)
    mirar = (f"comprueba que aquí hay de verdad {producto}; si es así, " if cve and producto else "") + clase.mirar
    partes = [_del_cve(info, cve, producto, etiquetas_de(r)), clase.es, aviso, MIRAR + mirar, DICE + limpiar(suyo, 700) if suyo else ""]
    ajeno = _texto(info.get("remediation"))
    acierto = limpiar(r.get("matcher-name") or "", 80)
    evidencia = "; ".join(x for x in (f"plantilla {r.get('template-id')}", f"acertó con «{acierto}»" if acierto else "", f"leyó: {leido}" if leido else "", que_contesto(r.get("response")),
                                      "completo en secretos.jsonl" if claves else "") if x)
    return Explicado(" ".join(x for x in partes if x), " ".join(x for x in (clase.arreglo, DICE + limpiar(ajeno, 400) if ajeno else "") if x), limpiar(evidencia, 700), leido, claves)


def _que_es(r: dict, severidad: str, cve: bool) -> tuple[Clase, bool]:
    """Su clase, y si solo es un dato."""
    info, etiquetas = _dic(r.get("info")), etiquetas_de(r)
    nombre = _texto(info.get("name"))
    fallos = [c for c in _FALLOS if not (cve and c.sin_cve)]
    if severidad == "info":
        reconoce = _SOLO_RECONOCE.search(nombre) and info.get("severity") != "unknown"
        por_nombre = next((c for c in fallos if c.seria and c.nombre and c.nombre.search(nombre)), None)
        if por_nombre and not (_es_de_claves(por_nombre) and _DE_UN_PROGRAMA.search(nombre) and not re.search(r"(?i)\bkeys?\b|exposure|disclosure|leak", nombre)):
            return por_nombre, False
        if not reconoce and (por_etiqueta := next((c for c in fallos if c.seria and c.etiquetas & etiquetas), None)):
            return por_etiqueta, False
        return next((c for c in _DATOS if c.etiquetas & etiquetas), _DATO), True
    return next((c for c in fallos if c.nombre and c.nombre.search(nombre)), None) or next((c for c in fallos if c.etiquetas & etiquetas), _FALLO), False


def _es_de_claves(clase: Clase) -> bool:
    return clase.etiquetas == _DE_CLAVES


def etiquetas_de(r: dict) -> set[str]:
    dichas = _dic(r.get("info")).get("tags") or []
    return {str(e).strip().lower() for e in (dichas.split(",") if isinstance(dichas, str) else dichas if isinstance(dichas, list) else [])}


def en_ingles(descripcion: str, remedio: str) -> tuple[str, str]:
    """Solo lo que decía la plantilla. Los escaneos antiguos no llevan nada más."""
    if MIRAR not in descripcion:
        return descripcion, remedio
    return descripcion.partition(DICE)[2], remedio.partition(DICE)[2]


def que_contesto(bruto: object) -> str:
    """«contestó 200 con la página «Panel»». Lo que diga por dentro no se copia: puede llevar datos de alguien."""
    cabecera, _, cuerpo = (bruto if isinstance(bruto, str) else "").partition("\r\n\r\n")
    if not (estado := re.match(r"HTTP/[\d.]+ (\d{3})\b", cabecera)):
        return ""
    if (titulo := re.search(r"(?i)<title\b[^>]{0,200}>([^<]{1,300})", cuerpo[:200_000])) and (dice := limpiar(html.unescape(titulo[1]), 80)):
        return f"contestó {estado[1]} con la página «{dice}»"
    tipo = re.search(r"(?im)^content-type:[ \t]*([\w.+/-]{1,80})", cabecera)
    return f"contestó {estado[1]}" + (f" con {len(cuerpo.encode('utf-8', 'replace'))} bytes de tipo {tipo[1]}" if tipo and cuerpo else "")


def programa(r: dict) -> tuple[str, str] | None:
    """Nombre y versión, si lo que hace la plantilla es reconocer un programa y nada más."""
    dicho = re.sub(r"[\s-]+", " ", _texto(_dic(r.get("info")).get("name")).replace(" - ", " · "))
    hallado = re.fullmatch(r"(?i)([^·]{2,60}?)(?: ·)? (?:technology |version )?detect(?:ion|ed|or)?", dicho)
    if not hallado or re.search(r"(?i)\b(?:end of life|panel|page|information)\b", hallado[1]) or "tech" not in etiquetas_de(r) or any(c.seria and c.etiquetas & etiquetas_de(r) for c in _FALLOS):
        return None
    leido = r.get("extracted-results")
    return hallado[1].strip(), next((str(x).removeprefix("v") for x in (leido if isinstance(leido, list) else []) if _NUMERO_DE_VERSION.fullmatch(str(x))), "")


def _leido(r: dict) -> tuple[str, tuple[str, ...]]:
    """Lo que sacó de la respuesta, con las claves tapadas, y las claves."""
    dichos = r.get("extracted-results") or []
    dichos = [str(x) for x in (dichos if isinstance(dichos, list) else [dichos])]
    bruto = r.get("response") if isinstance(r.get("response"), str) else ""
    todas = bool(etiquetas_de(r) & _DE_CLAVES or any(_TITULO_DE_CLAVES.search(_texto(x)) for x in (_dic(r.get("info")).get("name"), r.get("template-id")))
                 or any(_CAMPO_DE_CLAVE.search(_texto(r.get(x))) for x in ("extractor-name", "matcher-name")))
    claves = [x for x in dichos if not _NUMERO_DE_VERSION.fullmatch(x) and (todas or _va_tras_una_clave(x, bruto))]
    dentro = [*dict.fromkeys(v for x in dichos if x not in claves for v in _claves_en(x[:LARGO_LEIDO]))]
    ensena = ", ".join(enmascarar(x) if x in claves else tapar(x[:LARGO_LEIDO], _claves_en)[0] for x in dichos[:LEIDOS])
    return limpiar(ensena, 400), (*dict.fromkeys(claves), *dentro)


def _claves_en(texto: str) -> list[str]:
    vistas = dict.fromkeys([*(s.valor for s in secretos(texto)), *contrasenas(texto), *(m[1] for m in _CLAVE_CON_NOMBRE.finditer(texto) if not _NUMERO_DE_VERSION.fullmatch(m[1]))])
    return [v for v in vistas if not any(v != otra and v in otra for otra in vistas)]


def _va_tras_una_clave(valor: str, respuesta: str) -> bool:
    """Muchas plantillas sacan solo lo que hay detrás de «"password":». En la respuesta se ve qué era."""
    desde = 0
    for _ in range(5):
        if not valor or (donde := respuesta.find(valor, desde)) < 0:
            return False
        if _CLAVE_DELANTE.search(respuesta[max(0, donde - 60):donde]):
            return True
        desde = donde + 1
    return False


def _cves(r: dict) -> list[str]:
    dichos = _dic(_dic(r.get("info")).get("classification")).get("cve-id") or []
    return list(dict.fromkeys(str(c).upper() for c in [*(dichos if isinstance(dichos, list) else [dichos]), r.get("template-id")] if re.fullmatch(r"(?i)CVE-\d{4}-\d{1,9}", str(c))))


def _del_cve(info: dict, cves: list[str], producto: str, etiquetas: set[str]) -> str:
    if not cves:
        return ""
    ficha = _dic(info.get("classification"))
    nota, epss = _numero(ficha.get("cvss-score")), _numero(ficha.get("epss-score"))
    datos = [f"nota {nota:g} de 10" if nota else "", "ya se usa en ataques reales" if etiquetas & {"kev", "vkev"} else "", f"{epss * 100:.0f} % de probabilidad de ataque en 30 días" if epss >= 0.1 else ""]
    entre = ", ".join(d for d in datos if d)
    return f"Es un fallo conocido{f' de {producto}' if producto else ''}, el {', '.join(cves[:3])}{f' ({entre})' if entre else ''}."


def _dic(x: object) -> dict:
    return x if isinstance(x, dict) else {}


def _texto(x: object) -> str:
    return limpiar(x, 1_000) if isinstance(x, str) else ""


def _numero(x: object) -> float:
    return float(x) if isinstance(x, (int, float)) and 0 <= x <= 10 else 0.0
