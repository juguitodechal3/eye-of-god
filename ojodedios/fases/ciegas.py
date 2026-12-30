"""Fallos que no dan la cara: solo se notan en que la página cambia o en que tarda.

Para que no haya sustos, lo que se manda nunca lleva OR, ni comentarios que corten la consulta, ni nada
que escriba: como mucho devuelve las mismas filas que la petición normal, o ninguna.
"""

from __future__ import annotations

import random
import re
from collections.abc import Iterator
from dataclasses import dataclass
from urllib.parse import quote, unquote, urlsplit

from ..analisis.comparar import Pagina, comun
from ..analisis.galletas import leer
from ..analisis.parametros import clasificar
from ..analisis.puntos import Punto
from ..modelo import Hallazgo, cuenta, limpiar, orden_curl
from ..motor import Contexto
from ..red import Respuesta
from .comun import base_de, webs_principales
from .vulns import ERRORES_SQL, elegir_puntos

HILOS = 6
ESPERA = 3.0  # segundos que se le pide que tarde
MAXIMA = 4.0  # una web lenta necesita más, pero el cliente no espera tanto
HOLGURA = 2.5  # cuántas veces más que de costumbre tiene que tardar para que se note
RONDAS = 3
SOSPECHAS = 30
PARAMETROS_POR_SITIO = {"normal": 40, "profundo": 200}
SITIOS_CON_CABECERAS = {"normal": 20, "profundo": 200}
CABECERAS = {"User-Agent": "Mozilla/5.0", "Referer": "https://ojo.example/", "X-Forwarded-For": "127.0.0.1"}
COOKIES_POR_SITIO = 5

# «{v}» es el valor de siempre. Las dos mitades de cada pareja llevan las mismas palabras: así no engañan a un buscador.
PAREJAS_DE_NUMERO = ("{v} AND {a}<{b}", "{v}) AND ({a}<{b}")
PAREJAS_DE_TEXTO = ("{v}' AND '{a}'<'{b}", "{v}') AND ('{a}'<'{b}", "{v}%' AND '{a}%'<'{b}", '{v}" AND "{a}"<"{b}')
SQL_DE_NUMERO = {
    "MySQL": "{v}-(SELECT y FROM (SELECT(SLEEP({n}))y)x)",
    "PostgreSQL": "{v}-(SELECT 0 FROM PG_SLEEP({n}))",
    "SQL Server": "{v} WAITFOR DELAY '0:0:{n}'",
    "Oracle": "{v}-0*DBMS_PIPE.RECEIVE_MESSAGE('a',{n})",
}
SQL_DE_TEXTO = {
    "MySQL": "{v}'+(SELECT 5712934+y FROM (SELECT(SLEEP({n}))y)x)+'",
    "PostgreSQL": "{v}'||(SELECT '' FROM PG_SLEEP({n}))||'",
    "SQL Server": "{v}' WAITFOR DELAY '0:0:{n}",
    "Oracle": "{v}'||DBMS_PIPE.RECEIVE_MESSAGE('a',{n})||'",
    "MySQL con comillas dobles": '{v}"+(SELECT 5712934+y FROM (SELECT(SLEEP({n}))y)x)+"',
}
SQL_DE_ORDEN = {
    "MySQL": "{v},(SELECT y FROM (SELECT(SLEEP({n}))y)x)",
    "PostgreSQL": "{v},(SELECT 0 FROM PG_SLEEP({n}))",
}
ORDENES = (
    "{v};sleep {n};expr {a} + {b};",
    "{v}|sleep {n};expr {a} + {b}",
    "{v}&&sleep {n}&&expr {a} + {b}",
    "{v}\nsleep {n}\nexpr {a} + {b}\n",
    "{v}$(sleep {n};expr {a} + {b})",
    "{v}`sleep {n};expr {a} + {b}`",
    "{v}';sleep {n};expr {a} + {b};'",
    "{v};sleep${{IFS}}{n};",
    "{v}&ping -n {m} 127.0.0.1&set /a {a}+{b}&",
)
CODIGO = (
    ("Python", "__import__('time').sleep({n})"),
    ("Python", "{v}'+str(__import__('time').sleep({n}))+'"),
    ("PHP o Ruby", "sleep({n})"),
    ("PHP", "{v};sleep({n});"),
    ("PHP", "{v}'.sleep({n}).'"),
    ("Ruby", "{v}'+sleep({n}).to_s+'"),
)
# Tipo → título, severidad, qué significa, remedio y dónde leer más.
FICHAS = {
    "inyeccion-sql": ("Inyección SQL", "alta", "Lo que se manda acaba dentro de la consulta. Preguntando así se puede sacar toda la base de datos, letra a letra. No se ha extraído nada.",
                      "Usa consultas parametrizadas.", "https://portswigger.net/web-security/sql-injection/blind"),
    "inyeccion-nosql": ("Inyección NoSQL", "alta", "La base de datos obedece los operadores que lleve la dirección: con otros se saltan contraseñas y se leen fichas ajenas. No se ha extraído nada.",
                        "Convierte en texto cada parámetro antes de consultar, o rechaza los que lleguen como objeto.", "https://portswigger.net/web-security/nosql-injection"),
    "inyeccion-de-ordenes": ("Ejecuta órdenes del sistema", "critica", "Lo que se manda acaba en la línea de órdenes del servidor: quien lo aproveche hace en él lo que quiera. Solo se le ha pedido esperar y sumar.",
                             "No llames al sistema con datos de fuera; usa la función propia del lenguaje.", "https://portswigger.net/web-security/os-command-injection"),
    "inyeccion-de-codigo": ("Ejecuta el código que le mandan", "critica", "El programa evalúa como código propio lo que le llega: quien lo aproveche se hace con el servidor. Solo se le ha pedido esperar.",
                            "Nunca evalúes datos de fuera. Si necesitas cálculos, usa un analizador que solo entienda números y operadores.", "https://owasp.org/www-community/attacks/Code_Injection"),
}


@dataclass(frozen=True)
class Entrada:
    """Por dónde se cuela un dato: un parámetro de la dirección o de un formulario, una cabecera o una cookie."""
    punto: Punto
    nombre: str
    valor: str
    lugar: str = "parametro"

    def _cabecera(self, contenido: str) -> dict[str, str]:
        return {"Cookie": f"{self.nombre}={quote(contenido, safe='')}"} if self.lugar == "cookie" else {self.nombre: contenido}

    def mandar(self, ctx: Contexto, contenido: str) -> Respuesta | None:
        if self.lugar != "parametro":
            return self.punto.pedir(ctx, cabeceras=self._cabecera(contenido))
        return self.punto.con(self.nombre, quote(contenido, safe="")).pedir(ctx)

    def curl(self, contenido: str) -> str:
        if self.lugar != "parametro":
            return orden_curl(self.punto.url, cabeceras=self._cabecera(contenido))
        return self.punto.con(self.nombre, quote(contenido, safe="")).curl()

    @property
    def etiqueta(self) -> str:
        return f"Cookie {self.nombre}" if self.lugar == "cookie" else self.nombre

    @property
    def clave(self) -> tuple[str, str]:
        return urlsplit(self.punto.url).path, self.etiqueta


@dataclass(frozen=True)
class Sospecha:
    """Algo que ha tardado lo que se le pidió. Falta ver si es casualidad."""
    entrada: Entrada
    tipo: str
    que: str
    plantilla: str
    normal: float


def ejecutar(ctx: Contexto) -> str:
    ya = _sabidos(ctx)
    probados = probar(ctx, elegir_puntos(ctx))
    return f"{cuenta(probados, 'parámetro probado', 'parámetros probados')}, {cuenta(len(_sabidos(ctx) - ya), 'hallazgo', 'hallazgos')}"


def probar(ctx: Contexto, puntos: list[Punto], con_portadas: bool = True) -> int:
    """Cuántos parámetros ha probado."""
    ya = _sabidos(ctx)
    entradas = _entradas(ctx, puntos, con_portadas)
    sospechas: list[Sospecha] = []
    for _, resultado in ctx.paralelo(lambda e: _probar(ctx, e, ya), entradas, HILOS, "a ciegas"):
        hallazgos, nuevas = resultado or ([], [])
        for h in hallazgos:
            ctx.hallazgo(h)
        sospechas += nuevas
    _comprobar(ctx, sospechas)
    return sum(e.lugar == "parametro" for e in entradas)


def _sabidos(ctx: Contexto) -> set[tuple[str, str, str]]:
    return {(h.tipo, urlsplit(h.url).path, h.parametro) for h in ctx.estado.hallazgos.values() if h.tipo in FICHAS or h.tipo == "inyeccion-de-cabeceras"}


def _entradas(ctx: Contexto, puntos: list[Punto], con_portadas: bool) -> list[Entrada]:
    tope, por_sitio, vistas = PARAMETROS_POR_SITIO.get(ctx.opciones.modo, 40), {}, set()
    todas = [Entrada(punto, nombre, valor) for punto in puntos if punto.metodo == "GET" or ctx.profundo for nombre, valor in punto.parametros]
    entradas, sobran = [], 0
    for e in sorted(todas, key=lambda e: -len({"sqli", "rce", "idor"} & {*clasificar(e.nombre, e.valor)})):
        base = base_de(e.punto.url)
        if (base, e.punto.metodo, *e.clave) in vistas:
            continue
        vistas.add((base, e.punto.metodo, *e.clave))
        if por_sitio.get(base, 0) >= tope:
            sobran += 1
            continue
        por_sitio[base] = por_sitio.get(base, 0) + 1
        entradas.append(e)
    if sobran:
        ctx.nota(f"No se buscaron fallos a ciegas en {cuenta(sobran, 'parámetro', 'parámetros')}, por el límite de {tope} por sitio{'' if ctx.profundo else '; usa --profundo para más'}.")
    sitios = webs_principales(ctx)[:SITIOS_CON_CABECERAS.get(ctx.opciones.modo, 20)] if con_portadas else []
    for _, propias in ctx.paralelo(lambda base: _de_la_portada(ctx, Punto(ctx.estado.webs[base]["inicio"])), sitios):
        entradas += propias or []
    return entradas


def _de_la_portada(ctx: Contexto, portada: Punto) -> list[Entrada]:
    """Lo que un navegador manda sin que nadie lo escriba: muchas webs lo apuntan en su base de datos."""
    cabeceras = [Entrada(portada, nombre, valor, "cabecera") for nombre, valor in CABECERAS.items()]
    r = portada.pedir(ctx)
    galletas = {g.nombre: g for g in leer(r.todas("set-cookie"))} if r else {}
    return cabeceras + [Entrada(portada, n, unquote(g.valor.strip('"')), "cookie") for n, g in galletas.items() if not g.de_sesion][:COOKIES_POR_SITIO]  # tocar las de sesión solo la cierra


# ---- preguntar -------------------------------------------------------------

def _probar(ctx: Contexto, e: Entrada, ya: set) -> tuple[list[Hallazgo], list[Sospecha]]:
    """De lo barato a lo caro. Al encontrar un fallo en un sitio no se busca otra forma del mismo."""
    visitas = [r for _ in range(RONDAS) if (r := e.mandar(ctx, e.valor))]
    if len(visitas) < RONDAS or visitas[0].estado in (404, 410, 429):
        return [], []
    faltan = {tipo for tipo in FICHAS if (tipo, *e.clave) not in ya}
    hallazgos: list[Hallazgo] = []
    if e.lugar != "parametro":
        faltan &= {"inyeccion-sql"}
        hallazgos += [h] if "inyeccion-sql" in faltan and (h := _por_el_error(ctx, e, visitas)) else []
    else:
        hallazgos += _por_la_pagina(ctx, e, visitas, faltan)
    faltan -= {h.tipo for h in hallazgos}
    if any(h.tipo == "inyeccion-sql" for h in hallazgos):
        faltan.discard("inyeccion-de-codigo")  # a una consulta también se le puede decir «sleep(3)»

    espera = max(ESPERA, HOLGURA * max(r.ms for r in visitas) / 1000)
    if espera > MAXIMA:
        ctx.nota(f"{base_de(e.punto.url)} va muy lento: no se pudieron buscar ahí los fallos que solo se notan en lo que tarda.")
        return hallazgos, []
    sospechas = []
    for tipo, que, plantilla in _pruebas(e):
        if tipo not in faltan or ("\n" in plantilla and ("inyeccion-de-cabeceras", *e.clave) in ya):
            continue  # un salto de línea ahí rompe la respuesta y solo hace esperar
        a, b = random.randint(10_000, 49_999), random.randint(10_000, 49_999)
        r = e.mandar(ctx, contenido := _rellenar(plantilla, e.valor, espera, a, b))
        if r is None:
            continue
        if tipo == "inyeccion-de-ordenes" and str(a + b) in r.texto and _suma_otra_vez(ctx, e, plantilla):
            hallazgos.append(_hallazgo(e, tipo, contenido, f"se le mandó calcular la suma {a} + {b} y la página enseña {a + b}"))
            faltan.discard(tipo)
        elif r.ms >= segundos(espera) * 950 and (sin_pedirlo := e.mandar(ctx, _rellenar(plantilla, e.valor, 0, a, b))) and sin_pedirlo.ms < espera * 540:
            sospechas.append(Sospecha(e, tipo, que, plantilla, espera))
    return hallazgos, [s for s in sospechas if s.tipo in faltan]


def _pruebas(e: Entrada) -> Iterator[tuple[str, str, str]]:
    sql = [*SQL_DE_TEXTO.items()]
    if re.fullmatch(r"-?\d+(?:\.\d+)?", e.valor):
        sql = [*SQL_DE_NUMERO.items(), *sql]
    elif re.fullmatch(r"[A-Za-z_]\w*", e.valor) and "sqli" in clasificar(e.nombre, e.valor):
        sql = [*SQL_DE_ORDEN.items(), *sql]
    yield from (("inyeccion-sql", motor, p) for motor, p in sql)
    yield from (("inyeccion-de-ordenes", "", p) for p in ORDENES)
    yield from (("inyeccion-de-codigo", lenguaje, p) for lenguaje, p in CODIGO)


def segundos(n: float) -> float:
    """Desde uno, enteros: hay bases y programas que no admiten medio segundo."""
    return int(n + 0.5) if n >= 1 else n


def _rellenar(plantilla: str, valor: str, n: float, a: int, b: int) -> str:
    n = segundos(n)
    return plantilla.format(v=valor, n=f"{n:g}", m=round(n) + 1, a=a, b=b)


def _suma_otra_vez(ctx: Contexto, e: Entrada, plantilla: str) -> bool:
    """Con otros números y sin esperar: que no fuera un número que ya estaba en la página."""
    a, b = random.randint(50_000, 99_999), random.randint(50_000, 99_999)
    r = e.mandar(ctx, _rellenar(plantilla, e.valor, 0, a, b))
    return r is not None and str(a + b) in r.texto


# ---- por lo que enseña la página -------------------------------------------

def _por_el_error(ctx: Contexto, e: Entrada, visitas: list[Respuesta]) -> Hallazgo | None:
    """Una comilla rompe la consulta y dos la arreglan. En los parámetros ya lo ha mirado `vulns`."""
    if any(ERRORES_SQL.search(r.texto) for r in visitas):
        return None
    impar = e.mandar(ctx, f"{e.valor}'")
    if impar is None or not (error := ERRORES_SQL.search(impar.texto)):
        return None
    par = e.mandar(ctx, f"{e.valor}''")
    if par is None or ERRORES_SQL.search(par.texto):
        return None
    return _hallazgo(e, "inyeccion-sql", f"{e.valor}'", f"con una comilla sale un error de la base de datos: «{limpiar(error.group(0), 80)}»; con dos, no", "probable")


def _por_la_pagina(ctx: Contexto, e: Entrada, visitas: list[Respuesta], faltan: set[str]) -> list[Hallazgo]:
    normal, baila = comun([Pagina.de(r, f"{e.valor} AND") for r in visitas])

    def leer(punto: Punto, contenido: str) -> Pagina | None:
        r = punto.pedir(ctx)
        return Pagina.de(r, f"{contenido} {e.valor} AND").sin(baila) if r else None

    def ver(contenido: str) -> Pagina | None:
        return leer(e.punto.con(e.nombre, quote(contenido, safe="")), contenido)

    if ver(f"{e.valor}{_letras()}") in (None, normal):
        return []  # da igual lo que se le mande
    if "inyeccion-sql" in faltan and (h := _por_la_condicion(e, normal, ver)):
        return [h]
    if "inyeccion-nosql" in faltan and not e.punto.trozo and (h := _por_los_operadores(e, normal, leer)):
        return [h]
    return []


def _letras() -> str:
    return "".join(random.choices("bcdfghjk", k=6))


def _por_la_condicion(e: Entrada, normal: Pagina, ver) -> Hallazgo | None:
    """Con una condición verdadera la página sigue igual y con la contraria cambia, siempre."""
    numero = re.fullmatch(r"-?\d+(?:\.\d+)?", e.valor)
    for plantilla in (*(PAREJAS_DE_NUMERO if numero else ()), *PAREJAS_DE_TEXTO):
        falsas = set()
        for _ in range(RONDAS + 1):
            a, b = sorted(random.sample(range(1_000, 10_000), 2))
            verdad, mentira = (plantilla.format(v=e.valor, a=x, b=y) for x, y in ((a, b), (b, a)))
            if ver(verdad) != normal or (falsa := ver(mentira)) in (None, normal):
                break
            falsas.add(falsa)
        else:
            if len(falsas) == 1 and ver(e.valor) == normal:
                return _hallazgo(e, "inyeccion-sql", mentira,
                                 f"con una condición verdadera ({limpiar(verdad, 80)}) la página no cambia; con la falsa ({limpiar(mentira, 80)}) es otra. Repetido {RONDAS + 1} veces con números distintos",
                                 curl=f"{e.curl(verdad)}; {e.curl(mentira)}")
    return None


def _por_los_operadores(e: Entrada, normal: Pagina, leer) -> Hallazgo | None:
    """Solo Mongo entiende «usuario[$eq]=ana»: con lo mismo contesta igual, con otra cosa no, y un operador inventado no le vale."""
    def preguntar(operador: str, valor: str) -> tuple[Punto, Pagina | None]:
        punto = e.punto.con(e.nombre, quote(valor, safe=""), quote(f"{e.nombre}[${operador}]", safe=""))
        return punto, leer(punto, valor)

    for _ in range(2):
        bueno, igual = preguntar("eq", e.valor)
        if igual != normal or (otro := preguntar("eq", _letras()))[1] in (None, normal) or preguntar(_letras(), e.valor)[1] in (None, normal):
            return None
    return _hallazgo(e, "inyeccion-nosql", "", f"{limpiar(e.nombre, 60)}[$eq] con el valor de siempre da la misma página; con otro valor, o con un operador que no existe, da otra", curl=f"{bueno.curl()}; {otro[0].curl()}")


# ---- por lo que tarda ------------------------------------------------------

def _comprobar(ctx: Contexto, sospechas: list[Sospecha]) -> None:
    """De una en una: si se preguntara a la vez, unas retrasarían a otras."""
    listas: set[tuple] = set()
    if len(sospechas) > SOSPECHAS:
        ctx.nota(f"{cuenta(len(sospechas), 'prueba tardó', 'pruebas tardaron')} de más y solo se comprobaron {SOSPECHAS}: el servidor va muy lento. Repite el escaneo con menos ritmo.")
    for n, s in enumerate(sospechas[:SOSPECHAS]):
        donde = (base_de(s.entrada.punto.url), s.entrada.clave)
        ctx.consola.avance("comprobando lo que tarda", n, min(len(sospechas), SOSPECHAS))
        if (s.tipo, donde) in listas or (s.tipo == "inyeccion-de-codigo" and ("inyeccion-sql", donde) in listas) or not _lleva_el_compas(ctx, s):
            continue
        listas.add((s.tipo, donde))
        contenido = _rellenar(s.plantilla, s.entrada.valor, s.normal, 1, 2)
        quien = f" ({s.que})" if s.que else ""
        ctx.hallazgo(_hallazgo(s.entrada, s.tipo, contenido, f"la página tarda justo lo que se le pide{quien}: {', '.join(f'{segundos(x * s.normal):g} s' for x in _COMPAS)}",
                                curl=s.entrada.curl(contenido).replace("curl -sk -i", CURL_QUE_CUENTA, 1)))


_COMPAS = (1.5, 0, 0.6, 0, 1)
CURL_QUE_CUENTA = "curl -sk -o /dev/null -w '%{time_total} s\\n'"  # en vez de la página, lo que ha tardado


def _lleva_el_compas(ctx: Contexto, s: Sospecha) -> bool:
    """Si tarda cuando se le pide y en cuanto se le deja de pedir ya no, no es que la web vaya lenta."""
    for veces in _COMPAS:
        r = s.entrada.mandar(ctx, _rellenar(s.plantilla, s.entrada.valor, veces * s.normal, 1, 2))
        if r is None or not (r.ms >= segundos(veces * s.normal) * 950 if veces else r.ms < s.normal * 540):
            return False
    return True


def _hallazgo(e: Entrada, tipo: str, contenido: str, evidencia: str, confianza: str = "confirmada", curl: str = "") -> Hallazgo:
    titulo, severidad, descripcion, remedio, referencia = FICHAS[tipo]
    if tipo == "inyeccion-sql":
        titulo += (" a ciegas" if confianza == "confirmada" else "") + {"cabecera": " en una cabecera", "cookie": " en una cookie"}.get(e.lugar, "")
    return Hallazgo(tipo, titulo, severidad, confianza, base_de(e.punto.url), url=e.punto.url, parametro=e.etiqueta, evidencia=evidencia, reproducir=curl or e.curl(contenido),
                    descripcion=descripcion, remedio=remedio, referencias=[referencia])
