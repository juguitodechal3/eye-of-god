"""Búsquedas ya escritas para seguir a mano. Son enlaces: aquí no se pide nada, y solo se abren si alguien los pulsa."""

from __future__ import annotations

from urllib.parse import quote

_BUSCADAS = (
    ("Su código en GitHub, con claves", "https://github.com/search?type=code&q={}", '"{d}" AND (password OR secret OR token OR api_key)'),
    ("Ficheros que no deberían estar", "https://www.google.com/search?q={}", "site:{d} (ext:env OR ext:sql OR ext:log OR ext:bak OR ext:conf OR ext:yml)"),
    ("Documentos internos", "https://www.google.com/search?q={}", 'site:{d} (ext:pdf OR ext:docx OR ext:xlsx) ("confidencial" OR "uso interno" OR "confidential" OR "internal use")'),
    ("Páginas de entrada y API", "https://www.google.com/search?q={}", "site:{d} (inurl:login OR inurl:admin OR inurl:api OR inurl:swagger OR inurl:graphql)"),
    ("Lo que se ha dejado en otros sitios", "https://www.google.com/search?q={}", '"{d}" (site:pastebin.com OR site:trello.com OR site:notion.site OR site:docs.google.com OR site:jsfiddle.net)'),
    ("API publicadas en Postman", "https://www.postman.com/search?scope=public&type=all&q={}", "{d}"),
    ("Páginas viejas en Wayback Machine", "https://web.archive.org/web/*/{}", "*.{d}/*"),
    ("Certificados en crt.sh", "https://crt.sh/?q={}", "%.{d}"),
    ("Equipos en Shodan", "https://www.shodan.io/search?query={}", 'ssl.cert.subject.cn:"{d}"'),
)


def busquedas(dominio: str) -> list[tuple[str, str]]:
    return [(titulo, direccion.format(quote(texto.format(d=dominio), safe="*./" if "archive.org" in direccion else ""))) for titulo, direccion, texto in _BUSCADAS]
