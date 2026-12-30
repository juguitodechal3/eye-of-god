"""Las fases, en el orden en que se ejecutan. Cada una aprovecha lo que averiguaron las anteriores."""

from ..motor import Fase
from . import ciegas, contenido, cuentas, cves, dns, escondidos, llamadas, navegador, nuclei, paquetes, pasivo, puertas, puertos, rastreo, servicios, tocar, vulns, web

FASES = [
    Fase("pasivo", "Fuentes públicas", pasivo.ejecutar, activa=False),
    Fase("dns", "Nombres y DNS", dns.ejecutar),
    Fase("puertos", "Puertos y servicios", puertos.ejecutar, necesita=("dns",)),
    Fase("servicios", "Servicios por dentro", servicios.ejecutar, necesita=("puertos",)),
    Fase("web", "Sitios web y certificados", web.ejecutar, necesita=("dns",)),
    Fase("rastreo", "Rastreo y JavaScript", rastreo.ejecutar, necesita=("web",)),
    Fase("navegador", "En un navegador", navegador.ejecutar, necesita=("rastreo",)),
    Fase("contenido", "Contenido sin enlazar", contenido.ejecutar, necesita=("web",)),
    Fase("puertas", "Puertas cerradas", puertas.ejecutar, necesita=("rastreo",)),
    Fase("escondidos", "Lo escondido", escondidos.ejecutar, necesita=("rastreo",)),
    Fase("vulns", "Comprobación de vulnerabilidades", vulns.ejecutar, necesita=("rastreo",)),
    Fase("ciegas", "Fallos que no dan la cara", ciegas.ejecutar, necesita=("rastreo",)),
    Fase("llamadas", "Que el servidor llame", llamadas.ejecutar, necesita=("rastreo",)),
    Fase("cuentas", "Dentro, con cuenta", cuentas.ejecutar, necesita=("rastreo",)),
    Fase("cves", "CVE de las versiones detectadas", cves.ejecutar, necesita=("web",)),
    Fase("paquetes", "Paquetes sin dueño", paquetes.ejecutar, necesita=("rastreo",)),
    Fase("nuclei", "Plantillas de nuclei", nuclei.ejecutar, necesita=("web",)),
    Fase("tocar", "Pruebas que cambian cosas", tocar.ejecutar, necesita=("rastreo",)),
]
