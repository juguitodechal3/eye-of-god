"""Lo que solo se ve después de entrar, y si una cuenta llega a lo que es de otra.

Las cuentas las da quien escanea y son suyas. Se entra una vez con cada una, no se prueba ninguna
contraseña más, y ni la clave ni la sesión se escriben en ningún sitio.
"""

from __future__ import annotations

import itertools
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from urllib.parse import quote_plus, urljoin, urlsplit

from ..analisis.comparar import ensena, lo_dicho, palabras
from ..analisis.html import leer_pagina
from ..analisis.parametros import es_estatica, es_peligrosa, forma
from ..analisis.personales import mirar
from ..analisis.puntos import DE_FORMULARIO
from ..modelo import Hallazgo, cuenta, orden_curl
from ..motor import Contexto, Omitida
from ..navegador import Navegador
from ..red import REDIRECCIONES, Respuesta
from ..sesion import Cuenta, Sesion
from . import cache, ciegas, envios, escondidos, llamadas, navegador, tocar, tokens, vulns
from .comun import anotar_nombre, anotar_secreto, base_de, datos_a_la_vista
from .rastreo import Cosecha, apuntar, rastrear

ENTRADAS = "/login /entrar /signin /sign-in /users/sign_in /user/login /account/login /accounts/login/ /auth/login /admin/login /admin/ /wp-login.php /login.php /iniciar-sesion /acceso".split()
COMPARADAS = {"normal": 40, "profundo": 200}  # páginas de una cuenta que se intentan abrir con la otra
POR_FORMA = 3
DE_LOS_DOS = 8  # páginas que ven las dos cuentas y dicen cosas distintas a cada una
PAGINAS_ABIERTAS = {"normal": 5, "profundo": 25}  # en el navegador, con cada cuenta
SALTOS = 5
_USUARIO = re.compile(r"(?i)user|usuario|login|e?-?mail|correo|account|cuenta|\bid\b|identif|\bnick|\blog\b|dni|name")
_SEGUNDO_PASO = re.compile(r"(?i)otp|2fa|mfa|totp|verif\w{0,20}.?cod|cod\w{0,20}.?verif|two.?factor|captcha|authenticator")
_DE_MANDO = re.compile(r"(?i)(?:^|[/_-])(?:admin\w*|gesti[oó]n|manage\w*|staff|backoffice|usuarios|users|roles|panel|interno|internal|config\w*|settings|ajustes)(?:$|[/_-])")
_REFERENCIAS = ["https://portswigger.net/web-security/access-control/idor", "https://owasp.org/Top10/A01_2021-Broken_Access_Control/"]


def ejecutar(ctx: Contexto) -> str:
    if not ctx.cuentas:
        if ctx.opciones.cuentas:
            raise Omitida("hace falta volver a escribir las cuentas: no se guardan")
        return "sin cuentas: solo se ha mirado lo que ve cualquiera"
    antes, dentro, nuevas = len(ctx.estado.hallazgos), 0, 0
    por_sitio: dict[str, list[Cuenta]] = {}
    for c in ctx.cuentas:
        por_sitio.setdefault(base_de(c.sitio), []).append(c)
    for base, suyas in por_sitio.items():
        if base not in ctx.estado.webs:
            fuera = not ctx.alcance.permite_url(suyas[0].sitio)
            ctx.nota(f"No se entró en {base}: {'está fuera de tu alcance' if fuera else 'no se encontró ese sitio en este escaneo'}.")
            continue
        sesiones = [s for nombre, c in zip("ABCDEFGH", suyas) if (s := entrar(ctx, c, nombre))]
        dentro += len(sesiones)
        if sesiones:
            nuevas += _mirar_por_dentro(ctx, base, sesiones)
    return f"{cuenta(dentro, 'cuenta', 'cuentas')}, {cuenta(nuevas, 'dirección que solo se ve dentro', 'direcciones que solo se ven dentro')}, {cuenta(len(ctx.estado.hallazgos) - antes, 'hallazgo', 'hallazgos')}"


# ---- entrar ----------------------------------------------------------------

def entrar(ctx: Contexto, c: Cuenta, nombre: str) -> Sesion | None:
    """La sesión, si se ha conseguido. La clave se manda una sola vez."""
    base = base_de(c.sitio)
    if not ctx.alcance.permite_url(c.sitio):
        ctx.nota(f"No se entró en {base}: está fuera de tu alcance.")
        return None
    if c.pegado:
        return _con_lo_pegado(ctx, c, nombre, base)
    sesion = Sesion(nombre)
    with ctx.cliente.como(sesion):
        formulario = _formulario_de_entrada(ctx, c, base)
        if formulario is None:
            ctx.nota(f"No se encontró por dónde se entra en {base}. Entra tú con el navegador y da la cookie de la sesión en vez del usuario.")
            return None
        r = _seguir(ctx, ctx.pedir(formulario["accion"], metodo="POST", cuerpo=_rellenar(formulario, c).encode(),
                                   cabeceras={**DE_FORMULARIO, "Origin": base, "Referer": formulario["pagina"]}))
    if r is None:
        ctx.nota(f"{base} no contestó al entrar con la cuenta {nombre}.")
    elif _pide_otro_paso(r):
        ctx.nota(f"{base} pide un segundo paso para entrar con la cuenta {nombre}. Entra tú con el navegador y da la cookie de la sesión en vez del usuario.")
    elif r.estado >= 400 or _formulario(r) or sesion.vacia:
        ctx.nota(f"{base} no aceptó la cuenta {nombre}: revisa el usuario y la contraseña. Se probó una sola vez, para no bloquearla.")
    else:
        sesion.casa = r.url
        return sesion
    return None


def _con_lo_pegado(ctx: Contexto, c: Cuenta, nombre: str, base: str) -> Sesion | None:
    try:
        sesion = Sesion.pegada(nombre, c.sitio, c.pegado)
    except ValueError as e:
        ctx.nota(f"Lo pegado para la cuenta {nombre} no vale: {e}.")
        return None
    with ctx.cliente.como(sesion):
        r = ctx.pedir(c.sitio, seguir=True)
    if r is None or r.estado in (401, 403) or _formulario(r):
        ctx.nota(f"La sesión pegada para la cuenta {nombre} ya no abre {base}: copia una nueva del navegador.")
        return None
    return sesion


def _formulario_de_entrada(ctx: Contexto, c: Cuenta, base: str) -> dict | None:
    conocidos = [f["pagina"] for f in ctx.estado.formularios if f["clave"] and f["metodo"] == "POST" and base_de(f["pagina"]) == base]
    inicio = ctx.estado.webs.get(base, {}).get("inicio", f"{base}/")
    for url in dict.fromkeys([c.sitio, *conocidos, inicio, *(base + ruta for ruta in ENTRADAS)]):
        r = ctx.pedir(url, seguir=True)
        if r is not None and (f := _formulario(r)) and ctx.alcance.permite_url(f["accion"]) and _campo_del_usuario(f):
            return f
    return None


def _formulario(r: Respuesta) -> dict | None:
    """El de entrar: una sola contraseña. Los que tienen dos son de registrarse o de cambiarla."""
    if not r.es_html:
        return None
    return next((f for f in leer_pagina(r.texto, r.url).formularios if f["metodo"] == "POST" and sum(c["tipo"] == "password" for c in f["campos"]) == 1), None)


def _campo_del_usuario(f: dict) -> str:
    antes = []
    for campo in f["campos"]:
        if campo["tipo"] == "password":
            break
        if campo["tipo"] in ("text", "email", "tel", "number"):
            antes.append(campo["nombre"])
    return next((n for n in antes if _USUARIO.search(n)), antes[-1] if antes else "")


def _rellenar(f: dict, c: Cuenta) -> str:
    usuario, pares = _campo_del_usuario(f), []
    for campo in f["campos"]:
        nombre, tipo = campo["nombre"], campo["tipo"]
        if nombre == usuario:
            pares.append((nombre, c.usuario))
        elif tipo == "password":
            pares.append((nombre, c.clave))
        elif tipo not in ("checkbox", "radio", "button", "reset", "image", "file"):
            pares.append((nombre, campo["valor"]))
    return "&".join(f"{quote_plus(n)}={quote_plus(v)}" for n, v in pares)


def _seguir(ctx: Contexto, r: Respuesta | None) -> Respuesta | None:
    """Tras mandar la clave, los saltos se dan sin ella."""
    for _ in range(SALTOS):
        if r is None or r.estado not in REDIRECCIONES or not r.destino or not ctx.alcance.permite_url(r.destino):
            break
        r = ctx.pedir(urljoin(r.url, r.destino))
    return r


def _pide_otro_paso(r: Respuesta) -> bool:
    return r.es_html and any(_SEGUNDO_PASO.search(c["nombre"]) for f in leer_pagina(r.texto, r.url).formularios for c in f["campos"])


# ---- mirar -----------------------------------------------------------------

@dataclass(frozen=True)
class Vista:
    """Lo que el sitio le enseña a una cuenta."""
    sesion: Sesion
    cosecha: Cosecha
    antes: frozenset[str]  # lo que ya se veía sin entrar

    @property
    def enlazadas(self) -> set[str]:
        return self.cosecha.enlazadas | {self.sesion.casa}


def _mirar_por_dentro(ctx: Contexto, base: str, sesiones: list[Sesion]) -> int:
    """Cuántas direcciones nuevas ha enseñado la primera cuenta."""
    antes = frozenset(ctx.estado.urls)
    vistas = []
    for sesion in sesiones:  # todas antes de apuntar nada: lo de una no puede llegarle a la otra por aquí
        with ctx.cliente.como(sesion):
            vistas.append(Vista(sesion, rastrear(ctx, base, [sesion.casa, *_en_el_navegador(ctx, base, sesion)], solo_enlaces=bool(vistas)), antes))
    nuevas = _probar(ctx, base, vistas[0])
    _su_codigo(ctx, base, vistas[0])
    propias = sorted(vistas[0].enlazadas - antes, key=lambda u: (len(u), u))
    for h in cache.indiscreta(ctx, base, vistas[0].sesion, propias):
        ctx.hallazgo(h)
    hechas: set[str] = set()
    for de, otra in itertools.permutations(vistas, 2) if len(vistas) > 1 else [(vistas[0], None)]:
        for h in _comprobar_permisos(ctx, base, de, otra, hechas):
            ctx.hallazgo(h)
    for h in tokens.sin_comprobar(ctx, base, vistas[0].sesion, propias):  # al final: con un token raro puede cerrarse la sesión
        ctx.hallazgo(h)
    if len(vistas) == 1:
        ctx.nota(f"Con una sola cuenta en {base} no se puede ver si alguien llega a lo que es de otra persona: da una segunda cuenta tuya.")
    return nuevas


def _en_el_navegador(ctx: Contexto, base: str, sesion: Sesion) -> list[str]:
    """Las direcciones que solo pide el JavaScript de sus páginas."""
    if (nav := ctx.navegador) is None:
        return []
    return [u for u in _abrir_dentro(ctx, nav, base, sesion, [sesion.casa]).urls if base_de(u) == base]


def _su_codigo(ctx: Contexto, base: str, vista: Vista) -> None:
    """Las páginas de la cuenta con un JavaScript que no se ha visto en ninguna otra."""
    visto = ctx.estado.webs[base].get("con_codigo", {})
    if (nav := ctx.navegador) and (nuevas := [u for huella, u in vista.cosecha.con_codigo.items() if huella not in visto and u != vista.sesion.casa and not es_peligrosa(u)]):
        _abrir_dentro(ctx, nav, base, vista.sesion, nuevas)


def _abrir_dentro(ctx: Contexto, nav: Navegador, base: str, sesion: Sesion, paginas: Sequence[str]) -> navegador.Visto:
    visto = navegador.abrir(ctx, nav, base, paginas, PAGINAS_ABIERTAS.get(ctx.opciones.modo, 5), sesion)
    for h in visto.fallos:
        h.descripcion += " Solo se ve después de entrar con una cuenta."
        ctx.hallazgo(h)
    return visto


def _probar(ctx: Contexto, base: str, vista: Vista) -> int:
    """Busca fallos en lo que solo se ve dentro, siempre con esa cuenta."""
    a, cosecha = vista.sesion, vista.cosecha
    cosecha.urls.setdefault(a.casa, "con cuenta")
    nuevas = [u for u in cosecha.urls if u not in vista.antes]
    cosecha.urls = dict.fromkeys(nuevas, "con cuenta")
    formularios = apuntar(ctx, cosecha)
    suyos = {valor for _, valor in a.firmados()}
    for url, secreto in cosecha.secretos:
        if secreto.tipo != "JWT" and secreto.valor not in suyos:  # los de la propia sesión no son un hallazgo ni se guardan
            anotar_secreto(ctx, base, url, secreto)
    if nombres := [n for n in sorted(cosecha.nombres) if anotar_nombre(ctx, n, "con cuenta")]:
        ctx.nota(f"Dentro de {base} se nombran sitios que no se conocían: {', '.join(nombres[:8])}. Escanéalos aparte.")
    with ctx.cliente.como(a):
        for url, p in cosecha.personales:
            if p.con_claves:
                ctx.hallazgo(datos_a_la_vista(base, url, p))
        vulns.probar(ctx, vulns.elegir_puntos(ctx, nuevas, formularios))
        ciegas.probar(ctx, vulns.elegir_puntos(ctx, nuevas, []), con_portadas=False)
        llamadas.probar(ctx, [*vulns.elegir_puntos(ctx, nuevas, []), *envios.puntos(ctx, formularios)])
        escondidos.probar(ctx, escondidos.elegir_paginas(ctx, nuevas))
        tocar.subir(ctx, formularios)
        ya = {(h.tipo, h.parametro) for h in ctx.estado.hallazgos.values() if h.activo == base}  # las que ya ponía la portada
        for g in a.galletas:
            if ("cookie-insegura", g.nombre) not in ya:
                escondidos.cookie_sin_proteger(ctx, base, a.casa, g)
        escondidos.adivinar(ctx, {valor: (a.casa, nombre) for nombre, valor in a.firmados() if ("firma-adivinable", nombre) not in ya})
        if (r := ctx.pedir(a.casa, seguir=True)) is None or r.estado in (401, 403) or _formulario(r):
            ctx.nota(f"La sesión de la cuenta A en {base} se cerró a medias: puede que falten cosas por mirar.")
    return len(nuevas)


# ---- lo de una, con la otra -------------------------------------------------

def _comprobar_permisos(ctx: Contexto, base: str, de: Vista, otra: Vista | None, hechas: set[str]) -> list[Hallazgo]:
    """Abre con la otra cuenta, y sin ninguna, lo que el sitio solo le enseña a la primera."""
    ajenas = _solo_suyas(ctx, base, de, otra, hechas)
    b = otra.sesion if otra else None
    una, dos, con_b, sin_nadie = (_abrir(ctx, s, ajenas) for s in (de.sesion, de.sesion, b, None))
    inventadas = _abrir(ctx, b, map(_inventada, ajenas))
    plantilla = _dicho(_abrir(ctx, b, [otra.sesion.casa]).get(otra.sesion.casa)) if otra else set()
    propias = _palabras_propias(ctx, base, de, otra) if otra else set()
    formas_de_b = {forma(u) for u in otra.enlazadas} if otra else set()
    hallazgos = []
    for url in ajenas:
        ra = una.get(url)
        if ra is None or ra.estado != 200 or _formulario(ra):
            continue
        suyo = (_dicho(ra) & _dicho(dos.get(url))) - plantilla - _dicho(inventadas.get(_inventada(url))) - set(palabras(url)) - set(re.findall(r"\d+", url))
        sin_nombre = suyo - propias or suyo  # el nombre de cada cual sale en el menú de todas las páginas
        if not suyo:
            continue
        r0, rb, de_mando = sin_nadie.get(url), con_b.get(url), bool(_DE_MANDO.search(urlsplit(url).path))
        if ensena(r0, sin_nombre):
            if mirar(r0.texto).cuantos:
                hallazgos.append(_a_la_vista(base, url, "alta", "confirmada"))
            elif propias & _dicho(r0):
                hallazgos.append(_a_la_vista(base, url, "baja", "revisar"))
        elif otra and ensena(rb, sin_nombre):
            if propias & suyo & _dicho(rb):
                hallazgos.append(_sin_permiso(base, url, de.sesion, b, r0, "alta", "confirmada"))
            elif de_mando:
                hallazgos.append(_de_mando(base, url, de.sesion, b, r0))
            elif forma(url) in formas_de_b and not otra.cosecha.pendientes:
                hallazgos.append(_sin_permiso(base, url, de.sesion, b, r0, "media", "revisar"))
    return list({(h.tipo, forma(h.url)): h for h in reversed(hallazgos)}.values())


def _solo_suyas(ctx: Contexto, base: str, de: Vista, otra: Vista | None, hechas: set[str]) -> list[str]:
    """Hasta tres de cada forma: si una factura se ve, se ven todas."""
    ajenas, por_forma = [], Counter()
    for url in sorted(de.enlazadas - (otra.enlazadas if otra else de.antes), key=lambda u: (len(u), u)):
        clave = forma(url)
        if base_de(url) != base or es_peligrosa(url) or es_estatica(url) or clave in hechas or not (_con_numero(url) or _DE_MANDO.search(urlsplit(url).path)):
            continue
        por_forma[clave] += 1
        if por_forma[clave] <= POR_FORMA:
            ajenas.append(url)
    tope = COMPARADAS.get(ctx.opciones.modo, 40)
    if len(ajenas) > tope:
        ctx.nota(f"De {base} se comprobó de quién son {tope} páginas de {len(ajenas)}{'' if ctx.profundo else '; usa --profundo para más'}.")
    hechas |= {forma(u) for u in ajenas[:tope]}
    return ajenas[:tope]


def _abrir(ctx: Contexto, sesion: Sesion | None, urls: Iterable[str]) -> dict[str, Respuesta]:
    with ctx.cliente.como(sesion):
        return {u: r for u, r in ctx.paralelo(lambda u: ctx.pedir(u, seguir=True), dict.fromkeys(urls)) if r is not None}


def _palabras_propias(ctx: Contexto, base: str, de: Vista, otra: Vista) -> set[str]:
    """Las que en las mismas páginas le salen siempre a una y nunca a la otra: su nombre, su correo, sus cosas."""
    comunes = sorted((u for u in de.enlazadas & otra.enlazadas if base_de(u) == base and not es_peligrosa(u) and not es_estatica(u)), key=len)[:DE_LOS_DOS]
    una, dos, de_b, otra_de_b = (_abrir(ctx, s, comunes) for s in (de.sesion, de.sesion, otra.sesion, otra.sesion))
    propias: set[str] = set()
    for url in comunes:
        if all(url in vez for vez in (una, dos, de_b, otra_de_b)):
            propias |= {p for p in _dicho(una[url]) & _dicho(dos[url]) - _dicho(de_b[url]) - _dicho(otra_de_b[url]) if p.isalpha()}
    return propias


def _dicho(r: Respuesta | None) -> set[str]:
    return lo_dicho(r) if r is not None else set()


def _con_numero(url: str) -> bool:
    """Lleva dentro el número o la clave de una cosa concreta."""
    return bool(re.search(r"\{(?:n|id)\}", forma(url)) or re.search(r"(?:^|&)[^=&]+=(?:\d+|[0-9a-fA-F-]{16,})(?:&|$)", urlsplit(url).query))


def _inventada(url: str) -> str:
    """La misma dirección con un número que no existe. Si no lleva número, con un final inventado."""
    partes = urlsplit(url)
    ruta = partes.path + (f"?{partes.query}" if partes.query else "")
    otra = re.sub(r"(?<!\d)\d+(?=\D*$)", "987654321", ruta)
    return f"{partes.scheme}://{partes.netloc}{otra if otra != ruta else partes.path.rstrip('/') + '-ojo987'}"


def _evidencia(de: Sesion, b: Sesion, r0: Respuesta | None) -> str:
    sin_entrar = f"sin entrar contesta {r0.historia and 'mandando a otra página' or r0.estado}" if r0 is not None else "sin entrar no contesta"
    return f"el sitio solo se la enseña a la cuenta {de.nombre}, y con la cuenta {b.nombre} se abre igual; {sin_entrar}, y con una dirección inventada no sale"


def _sin_permiso(base: str, url: str, de: Sesion, b: Sesion, r0: Respuesta | None, severidad: str, confianza: str) -> Hallazgo:
    con_datos = f"Lleva datos que en las demás páginas solo le salen a la cuenta {de.nombre}." if confianza == "confirmada" else "No lleva nada que diga de quién es: mira si de verdad es algo privado."
    return Hallazgo(
        "permisos-entre-cuentas", "Una cuenta ve lo que es de otra", severidad, confianza, base, url=url, reproducir=b.para_repetir(orden_curl(url), url),
        descripcion=f"El sitio comprueba que has entrado, pero no que eso sea tuyo: cambiando la dirección se llega a lo de otras personas. {con_datos}",
        evidencia=_evidencia(de, b, r0), remedio="En el servidor, antes de enseñar algo, comprueba que es de quien lo pide.", referencias=_REFERENCIAS)


def _de_mando(base: str, url: str, de: Sesion, b: Sesion, r0: Respuesta | None) -> Hallazgo:
    return Hallazgo(
        "permisos-entre-cuentas", "Página de administración que abre otra cuenta", "alta", "probable", base, url=url, reproducir=b.para_repetir(orden_curl(url), url),
        descripcion="El sitio no le enseña el enlace a esa cuenta, pero si escribe la dirección, la página se abre.",
        evidencia=_evidencia(de, b, r0), remedio="Esconder el enlace no basta: comprueba en el servidor qué puede hacer cada cuenta.", referencias=_REFERENCIAS)


def _a_la_vista(base: str, url: str, severidad: str, confianza: str) -> Hallazgo:
    return Hallazgo(
        "datos-expuestos", "Lo de una cuenta, a la vista de cualquiera", severidad, confianza, base, url=url, reproducir=orden_curl(url),
        descripcion="El sitio solo enlaza esta página desde dentro de la cuenta, pero se abre igual sin haber entrado." + ("" if confianza == "confirmada" else " Puede ser un perfil público: míralo."),
        evidencia="sin mandar ninguna sesión sale lo mismo que con la cuenta, datos personales incluidos" if confianza == "confirmada" else "sin mandar ninguna sesión sale lo mismo que con la cuenta, con su nombre",
        remedio="Pide la sesión en el servidor antes de enseñarla, y comprueba que es de quien la pide.", referencias=_REFERENCIAS)
