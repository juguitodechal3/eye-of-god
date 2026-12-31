"""Un fallo convertido en un reporte listo para pegar en HackerOne, Bugcrowd y similares."""

from __future__ import annotations

import re
import shlex

from ..analisis import de_nuclei
from ..analisis.cvss import nota
from ..analisis.firmas import SIN_FIRMA
from ..modelo import AQUI, TU_SERVIDOR, Estado, Hallazgo, en_cada_orden, enmascarar, limpiar, pasos
from ..sesion import LA_TUYA, TOKEN_CAMBIADO
from .ingles import ESPANOL, INGLES, prueba_en_ingles, titulo_en_ingles
from .texto import CONFIANZA, QUE_HACER, SEVERIDAD, _bloque, _codigo, _plano, es_de_parametro, fecha

_DELICADAS = re.compile(r"(?i)^(cookie|authorization|proxy-authorization|x-api-key|x-auth-token|x-csrf-token|api-key)$")
_GRAVEDAD = {"critica": "Critical", "alta": "High", "media": "Medium", "baja": "Low", "info": "Informational"}
_TEXTOS = {
    False: {"gravedad": "Gravedad", "orientativo": "orientativo, revísalo", "donde": "Dónde", "parametro": "Parámetro", "tipo": "Tipo", "resumen": "Resumen", "en": ", en {}", "con": ", en el parámetro {}", "pasos": "Cómo repetirlo", "prueba": "Prueba", "impacto": "Qué puede hacer un atacante",
            "arreglo": "Cómo se arregla", "referencias": "Referencias", "visto": "Visto el", "mira": "Comprueba que pasa lo que dice «Prueba».",
            "aviso": "**Compruébalo a mano antes de mandarlo.** La herramienta lo da por «{}», no por confirmado."},
    True: {"gravedad": "Severity", "orientativo": "suggested, please review", "donde": "Affected asset", "parametro": "Parameter", "tipo": "Weakness", "resumen": "Summary", "en": " at {}", "con": ", in the parameter {}", "pasos": "Steps to reproduce", "prueba": "Evidence", "impacto": "Impact",
           "arreglo": "Remediation", "referencias": "References", "visto": "Observed on", "mira": "Check that you get the behaviour described under “Evidence”.",
           "aviso": "**Verify manually before submitting.** The tool rates this as “{}”, not as confirmed."},
}
_PASOS = {False: QUE_HACER, True: {"orden": "Run this command", "ordenes": "Run these commands, one after the other", "abre": "Open this address in a browser", "abre-dentro": "Log in with your own test account and, in that same browser, open this address", "consola": "Type this in the browser console of that page (F12 key)",
                                   "sube": "Upload a file named {} there, with this content"}}
_HUECOS = {  # lo que cada uno pone de lo suyo: cómo se llama en cada idioma y qué va ahí
    LA_TUYA: ("YOUR_SESSION", "Donde pone {} va la sesión de una cuenta tuya.", "Replace {} with a session of your own test account."),
    TOKEN_CAMBIADO: ("YOUR_MODIFIED_TOKEN", "Donde pone {} va el token de una cuenta tuya, cambiado como dice «Prueba».", "Replace {} with the token of your own test account, modified as described under “Evidence”."),
    SIN_FIRMA: ("YOUR_TOKEN_WITHOUT_ITS_SIGNATURE", "Donde pone {} va lo que da el sitio hasta el último punto, sin ese punto. Lo que sale es igual que lo que va detrás: la firma.",
                "Replace {} with the credential the site returns, up to its last dot and without it. The output equals what comes after that dot: the signature."),
    TU_SERVIDOR: ("YOUR-SERVER", "Donde pone {} va un servidor tuyo que apunte quién lo llama, o una dirección de interactsh o Burp Collaborator.",
                  "Replace {} with a server of your own that logs who calls it, or with an interactsh or Burp Collaborator address."),
}


def reporte(h: Hallazgo, e: Estado, ingles: bool = False) -> str:
    t = _TEXTOS[ingles]
    _, cwe, vector, supone, remedio = INGLES.get(h.tipo, ("", "", "", "", ""))
    titulo, impacto, arreglo = (titulo_en_ingles(h), supone, remedio) if ingles else (h.titulo, h.descripcion, h.remedio)
    suyo = h.origen == "nuclei" and h.tipo not in INGLES  # lo que decía la plantilla ya está en inglés
    if ingles and suyo:
        impacto, arreglo = de_nuclei.en_ingles(h.descripcion, h.remedio)
    donde, parametro = h.url or h.activo, h.parametro.replace(AQUI, "{here}") if ingles else h.parametro
    gravedad = _GRAVEDAD[h.severidad] if ingles else SEVERIDAD[h.severidad][0].capitalize()
    datos = [(t["gravedad"], gravedad + (f" (CVSS {nota(vector)}, {_codigo(vector)}, {t['orientativo']})" if vector else "")), (t["donde"], _codigo(donde)), (t["parametro"], _codigo(parametro) if es_de_parametro(h) or h.parametro in (h.reproducir or "") and h.parametro else ""),
             (t["tipo"], cwe), (t["visto"], e.inicio[:10] if ingles else fecha(e.inicio))]
    partes = [f"# {_plano(titulo)}"]
    if h.confianza != "confirmada":
        partes.append(t["aviso"].format({"probable": "probable", "revisar": "needs review"}[h.confianza] if ingles else CONFIANZA[h.confianza].lower()))
    partes += ["\n".join(f"- **{nombre}:** {valor}" for nombre, valor in datos if valor), f"## {t['resumen']}", _resumen(t, titulo, donde, parametro if es_de_parametro(h) else "")]
    if h.reproducir:
        partes += [f"## {t['pasos']}", *_como_repetirlo(h, ingles, t["mira"])]
    if h.evidencia:
        en_ingles = prueba_en_ingles(h.evidencia) if ingles else None
        partes += [f"## {t['prueba']}", *(["Tool output (Spanish):" if ESPANOL.search(h.evidencia) else "Tool output:"] if ingles and not en_ingles else []), _bloque(en_ingles or h.evidencia, "text")]
    if impacto := impacto or ("" if ingles and suyo else h.descripcion):
        partes += [f"## {t['impacto']}", _plano(impacto)]
    if arreglo:
        partes += [f"## {t['arreglo']}", _plano(arreglo)]
    if referencias := [r for r in h.referencias if re.match(r"https?://[^\s<>()\[\]]+$", r)]:
        partes += [f"## {t['referencias']}", "\n".join(f"- <{r}>" for r in referencias)]
    return "\n\n".join(p for p in partes if p) + "\n"


def _resumen(t: dict[str, str], titulo: str, donde: str, parametro: str) -> str:
    """Qué es y dónde está. Por qué importa se cuenta en su propio apartado."""
    return _plano(titulo).rstrip(".") + t["en"].format(_codigo(donde)) + (t["con"].format(_codigo(parametro)) if parametro else "") + "."


def _como_repetirlo(h: Hallazgo, ingles: bool, mira: str) -> list[str]:
    atacada = h.parametro.removeprefix("Cookie ") if h.parametro.startswith("Cookie ") else ""
    lista = pasos(en_cada_orden(h.reproducir, lambda orden: _sin_credenciales(orden, atacada)))
    partes = [x for n, p in enumerate(lista, 1) for x in (f"{n}. {_PASOS[ingles][p.que].format(_codigo(p.fichero))}:", _bloque(p.con, "sh" if p.que in ("orden", "ordenes") else ""))]
    partes.append(f"{len(lista) + 1}. {mira}")
    for hueco, (nombre, *explicacion) in _HUECOS.items():
        if hueco in h.reproducir:
            partes = [p.replace(hueco, nombre) for p in partes] if ingles else partes
            partes.append(explicacion[ingles].format(_codigo(nombre if ingles else hueco)))
    return partes


def _tapar(valor: str) -> str:
    return valor if valor in (LA_TUYA, TOKEN_CAMBIADO) else enmascarar(valor)


def _sin_credenciales(orden: str, atacada: str) -> str:
    """Las cookies y las cabeceras de acceso son de quien prueba: en un reporte no pintan nada. La cookie que falla sí: es la prueba."""
    try:
        trozos = shlex.split(orden)
    except ValueError:
        return limpiar(orden, 4000)
    enteros = list(trozos)
    for i, trozo in enumerate(enteros):
        nombre, dos_puntos, valor = trozo.partition(":")
        if i and enteros[i - 1] in ("-H", "--header") and dos_puntos and _DELICADAS.match(nombre.strip()):
            if nombre.strip().lower() == "cookie":
                tapado = "; ".join((f"{k}={v}" if k == atacada else f"{k}={_tapar(v)}") if igual else _tapar(k) for k, igual, v in (g.strip().partition("=") for g in valor.split(";")))
            else:
                tapado = " ".join(p if p.lower() in ("bearer", "basic", "digest", "token") else _tapar(p) for p in valor.split())
            trozos[i] = f"{nombre}: {tapado}"
    return orden if trozos == enteros else shlex.join(trozos)
