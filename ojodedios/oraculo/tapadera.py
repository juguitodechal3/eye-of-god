"""A una IA no le llegan ni secretos ni nombres de verdad. A la vuelta, los nombres son otra vez los suyos."""

from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

from ..alcance import dominio_registrable, es_ip
from ..analisis.claves import en_un_fichero
from ..analisis.js import secretos
from ..modelo import Estado

SECRETO = "[secreto]"
_DE_TODOS = {"administrator", "administrador", "admin", "guest", "invitado", "krbtgt", "root", "defaultaccount", "wdagutilityaccount", "www-data", "daemon", "nobody", "mysql", "postgres", "ftp", "anonymous"}
_PIEZA = re.compile(
    r"(?P<correo>[\w.+-]+@[\w-]+(?:\.[\w-]+)+)|(?P<ip>(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)|(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:]))|(?P<palabra>[\w$-]+(?:\.[\w$-]+)*)")
_ALIAS = re.compile(r"(?i)dominio\d+\.ejemplo|(?:equipo|empresa|usuario|persona)\d+")


class Tapadera:
    def __init__(self, e: Estado, carpeta: Path):
        self._alias: dict[tuple[str, str], str] = {}  # (clase, nombre en minúsculas) → cómo se le llama
        self._reales: dict[str, str] = {}
        self._cuantos: Counter[str] = Counter()
        self._secretos = sorted(_guardados(Path(carpeta)), key=len, reverse=True)
        self._usuarios = {u.lower() for d in e.ips.values() for u in d.get("usuarios", {}) if len(u) > 2 and u.lower() not in _DE_TODOS}
        dominios = sorted({d for nombre in _nombres(e) if "." in (d := dominio_registrable(nombre))}, key=lambda d: (-len(d), d))
        self._marcas = {d.split(".")[0] for d in dominios if len(d.split(".")[0]) > 2}
        if re.fullmatch(r"[^\W\d_][\w-]{2,40}", e.programa):
            self._marcas.add(e.programa.lower())
        self._programa = e.programa
        # Un nombre corto solo cuenta si va suelto: «web» no se busca dentro de «webs».
        formas = [rf"(?P<dominio>(?<![\w-])(?i:{'|'.join(map(re.escape, dominios))})(?![\w-]))"] if dominios else []
        if self._marcas:
            formas.append("(?P<marca>" + "|".join(f"(?i:{re.escape(m)})" if len(m) > 5 else rf"(?<![A-Za-z])(?i:{re.escape(m)})(?![a-z])" for m in sorted(self._marcas, key=lambda m: (-len(m), m))) + ")")
        self._de_aqui = re.compile("|".join(formas)) if formas else None

    # ---- a la ida ----------------------------------------------------------

    def sin_secretos(self, texto: str) -> str:
        for valor in self._secretos:
            texto = texto.replace(valor, SECRETO)
        for valor in sorted({*en_un_fichero(texto), *(s.valor for s in secretos(texto))} - {SECRETO}, key=len, reverse=True):
            texto = texto.replace(valor, SECRETO)
        return texto

    def tapar(self, texto: str) -> str:
        return _PIEZA.sub(self._cambiar, self.sin_secretos(texto))

    def _cambiar(self, m: re.Match) -> str:
        if m["correo"]:
            quien, _, donde = m[0].partition("@")
            return f"{self._llamar('usuario' if quien.lower() in self._usuarios else 'persona', quien)}@{self._sin_nombres(donde)}"
        if m["ip"]:
            return self._ip(m[0])
        trozos = m[0].split(".", 6)[:6]
        for n in range(len(trozos), 0, -1):  # «ana.ruiz.txt» lleva dentro a «ana.ruiz»
            if (quien := ".".join(trozos[:n])).lower() in self._usuarios:
                return self._llamar("usuario", quien) + self._sin_nombres(m[0][len(quien):])
        return self._sin_nombres(m[0])

    def _ip(self, texto: str) -> str:
        if not es_ip(texto) or (ip := ipaddress.ip_address(texto)).is_loopback or ip.is_link_local or ip.is_unspecified:
            return texto
        return self._llamar("equipo", texto)

    def _sin_nombres(self, texto: str) -> str:
        return self._de_aqui.sub(lambda m: self._llamar("dominio" if m.lastgroup == "dominio" else "empresa", m[0]), texto) if self._de_aqui else texto

    def _llamar(self, clase: str, nombre: str) -> str:
        clave = clase, nombre.lower()
        if clave not in self._alias:
            self._cuantos[clase] += 1
            alias = self._alias[clave] = f"{clase}{self._cuantos[clase]}" + (".ejemplo" if clase == "dominio" else "")
            self._reales[alias] = nombre.lower() if clase == "dominio" else self._programa if nombre.lower() == self._programa.lower() else nombre
        return self._alias[clave]

    # ---- a la vuelta -------------------------------------------------------

    def destapar(self, texto: str) -> str:
        return _ALIAS.sub(lambda m: self._reales.get(m[0].lower(), m[0]), texto)


def _nombres(e: Estado) -> Iterator[str]:
    de_equipos = (n for d in e.ips.values() for n in (*d.get("nombres", ()), d.get("equipo", {}).get("nombre", ""), d.get("equipo", {}).get("dominio", "")))
    for nombre in (*e.raices, *e.subdominios, *(w["host"] for w in e.webs.values()), *e.virtuales, *de_equipos, e.programa):
        nombre = nombre.lower().strip(".")
        if re.fullmatch(r"[\w-]+(?:\.[\w-]+)+", nombre) and not es_ip(nombre):
            yield nombre


def _guardados(carpeta: Path) -> set[str]:
    """Los que ya se han encontrado. Una palabra corriente se queda: quitarla de todas partes dejaría el texto sin sentido, y en su sitio ya va tapada."""
    try:
        lineas = (carpeta / "secretos.jsonl").read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return set()
    valores = set()
    for linea in lineas:
        try:
            valor = json.loads(linea)["valor"]
        except (ValueError, LookupError, TypeError):
            continue
        if isinstance(valor, str) and len(valor) > 3 and not re.fullmatch(r"[a-z]{4,7}", valor):
            valores.add(valor)
    return valores
