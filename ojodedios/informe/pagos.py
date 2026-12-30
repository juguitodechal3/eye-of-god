"""Si un fallo se suele pagar en los programas de recompensas. Es lo corriente, no una regla: cada programa tiene las suyas."""

from __future__ import annotations

from ..modelo import Hallazgo

SI, DEPENDE, NO = "Suele pagarse", "Depende", "Casi nunca se paga"
AVISO = "Lo de si se paga es lo corriente en los programas de recompensas. Manda lo que digan las reglas del tuyo."

_DATOS = "Según lo que haya dentro: con claves o datos de personas, sí."
_SOLO_SE_VE = "Que se vea no basta: hace falta enseñar qué se consigue con ello."
_HIGIENE = "Casi todos los programas lo dejan fuera, porque por sí solo no hace daño."
_PISTA = "Es una pista para encontrar otros, no un fallo."

SUELE = frozenset("""xss-reflejado xss-dom xss-almacenado xss-ciego inyeccion-sql inyeccion-nosql inyeccion-de-ordenes inyeccion-de-codigo inyeccion-de-plantilla inyeccion-de-cabeceras
    lectura-de-ficheros subida-sin-control subida-put ftp-escritura ssrf log4shell cache-envenenada cache-indiscreta guion-sin-dueno prohibido-saltado firma-adivinable firma-sin-comprobar
    datos-expuestos permisos-entre-cuentas secreto-expuesto env-expuesto credenciales-expuestas configuracion-expuesta git-expuesto repositorio-expuesto codigo-expuesto copia-expuesta
    volcado-de-memoria actuator depurador-expuesto servicio-sin-autenticar toma-de-subdominio paquete-sin-dueno""".split())
SEGUN = {
    "redireccion-abierta": "Sola, muchos la dejan fuera. Se paga si con ella robas algo, como el código de un «entrar con Google».",
    "cors": "Se paga si enseñas que desde otra web se leen datos privados de alguien.",
    "cabecera-host": "Se paga si cambias a dónde lleva el enlace de un correo de recuperación, o si una caché lo guarda.",
    "parametro-escondido": "Según lo que enseñe o cambie: unos datos internos, sí; un simple aviso de error, no.",
    "prototipo-contaminable": "Se paga si encuentras con qué ejecutar código en la página.",
    "version-vulnerable": "La versión sola no basta: hay que demostrar que ese fallo se puede usar ahí.",
    "mapa-de-fuentes": "El código solo, casi nunca. Se paga si dentro hay claves o direcciones que no se conocían y fallan.",
    "panel-expuesto": "Ver la puerta no basta: hace falta entrar, o un fallo en ella.",
    "fallo-de-nmap": "Repítelo a mano y enseña qué se consigue.",
    "transferencia-de-zona": "Se paga si enseña nombres internos que no se conocían.",
    "correo-abierto": "Se paga si demuestras que manda correo en nombre de otros.",
    "kerberos-sin-comprobar": _SOLO_SE_VE, "vpn-modo-agresivo": _SOLO_SE_VE, "smb-antiguo": _SOLO_SE_VE, "smb-anonimo": _SOLO_SE_VE, "ldap-anonimo": _SOLO_SE_VE,
    **dict.fromkeys(("listado-de-directorio", "historial-expuesto", "registro-expuesto", "phpinfo", "server-status", "metricas", "carpeta-compartida", "fichero-delicado", "posible-contrasena"), _DATOS),
}
POCO = {
    "cookie-insegura": "Casi todos lo dejan fuera. Guárdalo: sube la gravedad de un XSS en el mismo sitio.",
    "correo-suplantable": "Muchos lo dejan fuera por escrito. Mira las reglas antes de mandarlo.",
    "servicio-expuesto": "Un puerto abierto no es un fallo: hace falta enseñar qué se consigue con él.",
    **dict.fromkeys(("cabeceras", "certificado", "tls-obsoleto", "crossdomain", "rdp-sin-nla", "smb-sin-firma", "ds-store", "estado-nginx"), _HIGIENE),
    **dict.fromkeys(("openapi", "graphiql", "graphql-introspeccion", "actuator-indice", "usuarios-wordpress", "usuarios-a-la-vista", "dns-interno"), _PISTA),
}


def se_paga(h: Hallazgo) -> tuple[str, str]:
    """Lo que suele pasar y por qué."""
    if h.tipo in POCO or h.severidad == "info":
        return NO, POCO.get(h.tipo, _PISTA)
    if h.tipo == "prototipo-contaminable" and h.severidad == "media":
        nivel, porque = SI, "Con él se ejecuta código en la página: cuenta como un XSS."
    elif h.tipo in SEGUN:
        nivel, porque = DEPENDE, SEGUN[h.tipo]
    elif h.tipo in SUELE or h.severidad in ("critica", "alta"):
        nivel, porque = SI, "Es de los que buscan los programas de recompensas."
    else:
        nivel, porque = DEPENDE, _SOLO_SE_VE
    return nivel, porque if h.confianza == "confirmada" else f"Primero demuéstralo a mano. {porque}"
