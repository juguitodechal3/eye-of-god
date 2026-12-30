"""Lo que dice un sitio en su security.txt: a quién se avisa de un fallo y con qué reglas."""

from __future__ import annotations

import re

from ..modelo import limpiar

_LINEA = re.compile(r"(?im)^(contact|policy|expires):[ \t]*(\S[^\r\n]{0,300})")
_WEB = re.compile(r"https?://[^\s<>\"']+$", re.I)
_CORREO = re.compile(r"(?:mailto:)?([\w.+-]+@[\w-]+(?:\.[\w-]+)+)$", re.I | re.A)


def leer(texto: str) -> dict | None:
    """Nada si no dice a quién escribir: entonces no es un security.txt."""
    dice = {"contact": [], "policy": [], "expires": []}
    for clave, valor in _LINEA.findall(texto[:20_000]):
        dice[clave.lower()].append(valor.strip())
    contacto = [limpiar(m[1] if (m := _CORREO.match(v)) else v, 200) for v in dice["contact"] if _CORREO.match(v) or _WEB.match(v)]
    if not contacto:
        return None
    return {"contacto": list(dict.fromkeys(contacto))[:5], "reglas": next((limpiar(v, 300) for v in dice["policy"] if _WEB.match(v)), ""),
            "caduca": next((v[:10] for v in dice["expires"] if re.match(r"\d{4}-\d\d-\d\d", v)), "")}
