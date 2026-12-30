"""Servicios que un tercero puede reclamar si el objetivo dejó un CNAME apuntando a ellos.

Resumen propio a partir del proyecto público can-i-take-over-xyz.
"""

from __future__ import annotations

from dataclasses import dataclass

REFERENCIA = "https://github.com/EdOverflow/can-i-take-over-xyz"


@dataclass(frozen=True)
class Servicio:
    nombre: str
    sufijos: tuple[str, ...]
    huella: str = ""         # texto que muestra el servicio cuando nadie ha reclamado el nombre
    sin_dns: bool = False    # reclamable cuando el destino deja de existir en DNS
    dudoso: bool = False     # el proveedor suele pedir verificación; hay que comprobarlo a mano


SERVICIOS = (
    Servicio("GitHub Pages", ("github.io",), "There isn't a GitHub Pages site here."),
    Servicio("Amazon S3", ("amazonaws.com",), "<Code>NoSuchBucket</Code>"),
    Servicio("AWS Elastic Beanstalk", ("elasticbeanstalk.com",), sin_dns=True),
    Servicio("Azure", ("azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net", "blob.core.windows.net",
                       "azureedge.net", "azure-api.net", "azurecontainer.io", "database.windows.net", "azurehdinsight.net",
                       "search.windows.net", "servicebus.windows.net", "redis.cache.windows.net"), sin_dns=True),
    Servicio("Heroku", ("herokuapp.com", "herokudns.com", "herokussl.com"), "herokucdn.com/error-pages/no-such-app.html", dudoso=True),
    Servicio("Bitbucket", ("bitbucket.io",), "Repository not found"),
    Servicio("Ghost", ("ghost.io",), "Site unavailable&hellip;", dudoso=True),
    Servicio("Pantheon", ("pantheonsite.io",), "The gods are wise, but do not know of the site which you seek."),
    Servicio("Surge", ("surge.sh",), "project not found"),
    Servicio("Shopify", ("myshopify.com",), "Sorry, this shop is currently unavailable.", dudoso=True),
    Servicio("Tumblr", ("domains.tumblr.com",), "Whatever you were looking for doesn't currently exist at this address.", dudoso=True),
    Servicio("WordPress.com", ("wordpress.com",), "Do you want to register"),
    Servicio("Read the Docs", ("readthedocs.io",), "The link you have followed or the URL that you entered does not exist."),
    Servicio("Netlify", ("netlify.app", "netlify.com"), "Not Found - Request ID:", dudoso=True),
    Servicio("Webflow", ("proxy.webflow.com", "proxy-ssl.webflow.com"), "The page you are looking for doesn't exist or has been moved.", dudoso=True),
    Servicio("Fastly", ("fastly.net",), "Fastly error: unknown domain", dudoso=True),
    Servicio("Help Scout", ("helpscoutdocs.com",), "No settings were found for this company:"),
    Servicio("Help Juice", ("helpjuice.com",), "We could not find what you're looking for."),
    Servicio("Strikingly", ("s.strikinglydns.com",), "PAGE NOT FOUND."),
    Servicio("Uptime Robot", ("stats.uptimerobot.com",), "page not found"),
    Servicio("Ngrok", ("ngrok.io",), "Tunnel *.ngrok.io not found"),
    Servicio("Worksites", ("worksites.net",), "Hello! Sorry, but the website you&rsquo;re looking for doesn&rsquo;t exist."),
    Servicio("Agile CRM", ("agilecrm.com",), "Sorry, this page is no longer available."),
    Servicio("Canny", ("cname.canny.io",), "Company Not Found"),
    Servicio("SmugMug", ("domains.smugmug.com",), sin_dns=True),
)


def servicio_de(cname: str) -> Servicio | None:
    return next((s for s in SERVICIOS if any(cname == x or cname.endswith("." + x) for x in s.sufijos)), None)
