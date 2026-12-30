"""Infraestructura de terceros: útil saberlo y mala idea escanearle los puertos."""

import re

CDN_POR_ASN = {
    "13335": "Cloudflare", "209242": "Cloudflare", "54113": "Fastly", "20940": "Akamai", "16625": "Akamai", "12222": "Akamai",
    "32787": "Akamai", "19551": "Imperva", "30148": "Sucuri", "60068": "CDN77", "15133": "Edgio", "199524": "Gcore",
}
CDN_POR_CNAME = {
    "cloudfront.net": "CloudFront", "akamaiedge.net": "Akamai", "akamai.net": "Akamai", "edgekey.net": "Akamai", "edgesuite.net": "Akamai",
    "akamaized.net": "Akamai", "fastly.net": "Fastly", "fastlylb.net": "Fastly", "azureedge.net": "Azure CDN", "azurefd.net": "Azure Front Door",
    "cdn.cloudflare.net": "Cloudflare", "incapdns.net": "Imperva", "impervadns.net": "Imperva", "sucuri.net": "Sucuri",
    "b-cdn.net": "Bunny", "cdn77.org": "CDN77", "edgecastcdn.net": "Edgio", "gcdn.co": "Gcore",
}
# Servicios donde la máquina es del proveedor, no del objetivo.
ALOJADO_POR_CNAME = {
    "github.io": "GitHub Pages", "gitlab.io": "GitLab Pages", "herokudns.com": "Heroku", "herokuapp.com": "Heroku", "zendesk.com": "Zendesk",
    "myshopify.com": "Shopify", "wpengine.com": "WP Engine", "netlify.app": "Netlify", "netlify.com": "Netlify", "vercel-dns.com": "Vercel",
    "statuspage.io": "Statuspage", "hubspot.net": "HubSpot", "pantheonsite.io": "Pantheon", "squarespace.com": "Squarespace",
    "ghost.io": "Ghost", "webflow.com": "Webflow", "wixdns.net": "Wix", "readthedocs.io": "Read the Docs", "helpscoutdocs.com": "Help Scout",
    "intercom.help": "Intercom", "freshdesk.com": "Freshdesk", "atlassian.net": "Atlassian", "pages.dev": "Cloudflare Pages",
    "azurewebsites.net": "Azure App Service", "trafficmanager.net": "Azure Traffic Manager",
}
_CUBO_S3 = re.compile(r"(?:^|\.)s3(?:[.-][a-z0-9-]+)*\.amazonaws\.com$")  # EC2 y los balanceadores sí son del objetivo


def proveedor(cnames: list[str], asn: str = "") -> tuple[str, bool]:
    """Devuelve (proveedor, si es una CDN). Vacío si la infraestructura parece del objetivo."""
    for tabla, es_cdn in ((CDN_POR_CNAME, True), (ALOJADO_POR_CNAME, False)):
        for cname in cnames:
            for sufijo, nombre in tabla.items():
                if cname == sufijo or cname.endswith("." + sufijo):
                    return nombre, es_cdn
    if any(_CUBO_S3.search(cname) for cname in cnames):
        return "Amazon S3", False
    return CDN_POR_ASN.get(asn, ""), asn in CDN_POR_ASN
