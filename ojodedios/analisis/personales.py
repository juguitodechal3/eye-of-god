"""Datos de personas en lo que contesta una dirección: de qué clase y cuántos. Se cuentan, no se guardan."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field

TOPE = 1_000_000  # caracteres que se miran
VALORES = 50_000

_CORREO = re.compile(r"(?<![\w.+@-])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,4}(?![\w@-])")
_DE_LA_CASA = re.compile(r"(?i)(?:info|contact\w*|support|soporte|help\w*|ayuda|hola|hello|ventas|sales|admin\w*|webmaster|no-?reply|prensa|press|priva\w+|legal|dpo|office|oficina|team|equipo|secur\w+|segurid\w+|abuse|postmaster|marketing|jobs|empleo|career\w*|newsletter|user|usuario|test|e?mail|correo|name|nombre|you|tu|ejemplo|example)@.*")
_TELEFONO = re.compile(r"(?i)(?:.*_)?(?:tel(?:e(?:fono|phone))?|phone(?:_?number)?|movil|mobile|celular)")
_DOCUMENTO = re.compile(r"(?i)(?:.*_)?(?:dni|nif|nie|ssn|passport|pasaporte|cedula|curp|cpf|social_?security(?:_?number)?)")
_CONTRASENA = re.compile(r"(?i)(?:.*_)?(?:pass(?:word|wd)?|pwd|contrase(?:ñ|n)a)(?:_?(?:hash|digest|md5|sha\d*))?|hash(?:ed)?_?password")
_RESUMEN = re.compile(r"\$2[abxy]\$\d\d\$[./A-Za-z0-9]{53}|\$argon2i?d?\$[^\s\"'<]{20,200}|\$[156]\$[^\s\"'<]{10,130}|\{S?SHA\d*\}[A-Za-z0-9+/=]{20,120}|pbkdf2[_:]sha\d+[$:][^\s\"'<]{20,200}|scrypt:\d+:\d+:\d+\$[^\s\"'<]{20,250}")
_DNI = re.compile(r"[XYZ]?\d{7,8}-?[A-Z]")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")
_TARJETA = re.compile(r"(?<![\d-])(?:[2-6]\d{3}([ -])\d{4}\1\d{4}\1\d{4}|3[47]\d\d([ -])\d{6}\2\d{5})(?![\d-])")
_DE_TARJETA = re.compile(r"(?i)(?:.*_)?(?:card|tarjeta|pan|cc)(?:_?num(?:ber|ero)?)?")
_QUIEN_LO_HIZO = re.compile(r"(?i)authors?|autor(?:es)?|maintainers?|contributors?|publisher|_npmUser")
_UNO = {"correos": "correo", "teléfonos": "teléfono", "documentos": "documento de identidad", "cuentas de banco": "cuenta de banco", "tarjetas": "tarjeta de pago", "contraseñas": "contraseña o su resumen"}
_VARIOS = {"documentos": "documentos de identidad", "tarjetas": "tarjetas de pago", "contraseñas": "contraseñas o sus resúmenes"}


@dataclass(frozen=True)
class Personales:
    cuantos: dict[str, int] = field(default_factory=dict)

    @property
    def con_claves(self) -> bool:
        return "contraseñas" in self.cuantos

    @property
    def de_varios(self) -> bool:
        """Hay datos de más de una persona: no es el contacto de la casa."""
        return any(n > 1 for n in self.cuantos.values())

    def __str__(self) -> str:
        partes = [f"{n} {_UNO[que] if n == 1 else _VARIOS.get(que, que)}" for que, n in self.cuantos.items()]
        return " y ".join(filter(None, (", ".join(partes[:-1]), *partes[-1:])))


def mirar(texto: str) -> Personales:
    texto = texto[:TOPE]
    vistos: dict[str, set[str]] = {que: set() for que in _UNO}
    try:
        valores = list(_valores(json.loads(texto))) if texto.lstrip()[:1] in ("{", "[") else None
    except (ValueError, RecursionError):
        valores = None
    if valores is None:
        _sueltos(texto, vistos)
    else:
        for clave, valor in valores:
            _por_su_nombre(clave, valor, vistos)
            _sueltos(valor, vistos)
    return Personales({que: len(cuales) for que, cuales in vistos.items() if cuales})


def _valores(cosa: object) -> Iterator[tuple[str, str]]:
    pendientes, vistos = [("", cosa)], 0
    while pendientes and vistos < VALORES:
        clave, valor = pendientes.pop()
        vistos += 1
        if isinstance(valor, dict):
            pendientes += [(str(k), v) for k, v in valor.items() if not _QUIEN_LO_HIZO.fullmatch(str(k))]
        elif isinstance(valor, list):
            pendientes += [(clave, v) for v in valor]
        elif isinstance(valor, (str, int)) and not isinstance(valor, bool):
            yield clave[:80], str(valor)[:2000]


def _por_su_nombre(clave: str, valor: str, vistos: dict[str, set[str]]) -> None:
    clave, cifras = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", clave), re.sub(r"\D", "", valor)
    if _TELEFONO.fullmatch(clave) and 7 <= len(cifras) <= 15 and re.fullmatch(r"[\d+() ./-]+", valor):
        vistos["teléfonos"].add(cifras[-9:])
    elif _DOCUMENTO.fullmatch(clave) and len(cifras) >= 6 and len(valor) <= 25:
        vistos["documentos"].add(valor)
    elif _DE_TARJETA.fullmatch(clave) and 13 <= len(cifras) <= 19 and _luhn(cifras):
        vistos["tarjetas"].add(cifras)
    elif (_CONTRASENA.fullmatch(clave) and re.search(r"\d", valor) or clave.lower() == "clave" and re.fullmatch(r"(?=.*[a-z])(?=.*[A-Z])(?=.*\d)\S{8,}", valor)) and re.fullmatch(r"\S{4,300}", valor):
        vistos["contraseñas"].add(valor)
    if _DNI.fullmatch(valor) and _dni(valor):
        vistos["documentos"].add(valor)


def _sueltos(texto: str, vistos: dict[str, set[str]]) -> None:
    """Lo que se reconoce por su forma, esté donde esté."""
    if "@" in texto:
        vistos["correos"] |= {c.lower() for c in _CORREO.findall(texto) if not _DE_LA_CASA.fullmatch(c)}
    if "$" in texto or "{" in texto or "pbkdf2" in texto or "scrypt" in texto:
        vistos["contraseñas"] |= set(_RESUMEN.findall(texto))
    vistos["cuentas de banco"] |= {i for m in _IBAN.finditer(texto) if _iban(i := m[0].replace(" ", ""))}
    vistos["tarjetas"] |= {t for m in _TARJETA.finditer(texto) if _luhn(t := re.sub(r"\D", "", m[0]))}


def _luhn(cifras: str) -> bool:
    return len(set(cifras)) > 1 and sum(sum(divmod(int(c) * (1 + i % 2), 10)) for i, c in enumerate(reversed(cifras))) % 10 == 0


def _iban(iban: str) -> bool:
    return 15 <= len(iban) <= 34 and int("".join(str(int(c, 36)) for c in iban[4:] + iban[:4])) % 97 == 1


def _dni(valor: str) -> bool:
    valor = valor.replace("-", "")
    return "TRWAGMYFPDXBNJZSQVHLCKE"[int(valor[:-1].translate(str.maketrans("XYZ", "012"))) % 23] == valor[-1] and len(set(valor[:-1])) > 1
