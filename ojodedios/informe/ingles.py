"""Lo que dice cada tipo de fallo en inglés, para los reportes: título, CWE, vector CVSS 3.1 orientativo, qué supone y cómo se arregla. Y la prueba, que se escribe en español, dicha en inglés."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..modelo import Hallazgo

ESPANOL = re.compile(r"(?i)\b(?:el|la|los|las|una?|con|sin|que|por|para|del?|se|su|en|es|y)\b")
_HUECO = re.compile(r"\{ ?\}")

_REMOTO = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U"
_TODO, _LEER, _POCO, _NADA = f"{_REMOTO}/C:H/I:H/A:H", f"{_REMOTO}/C:H/I:N/A:N", f"{_REMOTO}/C:L/I:N/A:N", f"{_REMOTO}/C:N/I:N/A:N"
_NAVEGADOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"

_BLOQUEAR = "Block public access to the file, remove it from the web root and rotate every credential it contained."
_CERRAR = "Require authentication and restrict access by network to the hosts that need it."

INGLES: dict[str, tuple[str, str, str, str, str]] = {
    # ---- web ----
    "xss-reflejado": ("Reflected cross-site scripting (XSS)", "CWE-79", _NAVEGADOR, "Input is reflected without escaping. An attacker who gets a victim to open a crafted link can run JavaScript in their session.", "Escape output for its HTML context and add a Content-Security-Policy."),
    "subida-sin-control": ("Unrestricted file upload", "CWE-434", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Uploaded files are not restricted by type and remain reachable, so an attacker can have the server run code or host pages on the site.", "Accept only the file types you need by checking their content, rename them and store them where nothing is executed."),
    "subida-put": ("Unauthenticated file upload via HTTP PUT", "CWE-434", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Anyone can write files to the web server with PUT, which allows defacement and, if scripts are executed, full compromise.", "Disable PUT/WebDAV writes or require authentication."),
    "ftp-escritura": ("Anonymous FTP upload allowed", "CWE-732", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:L", "Anonymous users can write files. If the folder is also served by the web server, this leads to code execution.", "Remove write permission for anonymous users or require an account."),
    "xss-dom": ("DOM-based cross-site scripting (XSS)", "CWE-79", _NAVEGADOR, "Client-side code writes part of the page address into the document without sanitising it. An attacker who gets a victim to open a crafted link can run JavaScript in their session.", "Write untrusted text with textContent, or sanitise it before inserting it as HTML."),
    "prototipo-contaminable": ("Client-side prototype pollution", "CWE-1321", _NAVEGADOR, "Client-side code turns the page address into nested objects without rejecting special keys, so a crafted link adds properties to every object on the page. Combined with a script gadget this leads to DOM-based XSS.", "Reject the keys __proto__, constructor and prototype, or store parsed parameters in a Map or in Object.create(null)."),
    "xss-almacenado": ("Stored cross-site scripting (XSS)", "CWE-79", "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:L/A:N", "Text submitted through a form is stored and later rendered without escaping, so an attacker can run JavaScript in the session of anyone who opens the page.", "Escape output for its HTML context, including data read back from the database, and add a Content-Security-Policy."),
    "inyeccion-sql": ("SQL injection", "CWE-89", f"{_REMOTO}/C:H/I:H/A:H", "Input reaches the SQL query unescaped. An attacker can read, and depending on privileges modify, the whole database.", "Use parameterised queries."),
    "inyeccion-nosql": ("NoSQL injection", "CWE-943", f"{_REMOTO}/C:H/I:L/A:N", "Query operators sent in the parameter name are executed by the database, which allows bypassing authentication and reading other records.", "Cast every parameter to a string before querying, or reject parameters that arrive as objects."),
    "inyeccion-de-ordenes": ("OS command injection", "CWE-78", _TODO, "Input reaches a shell command line. An attacker can run arbitrary commands on the server.", "Do not build shell commands from user input; use the language's own API."),
    "inyeccion-de-codigo": ("Server-side code injection", "CWE-94", _TODO, "Input is evaluated as code by the application. An attacker can take over the server.", "Never evaluate user input as code."),
    "inyeccion-de-plantilla": ("Server-side template injection", "CWE-1336", _TODO, "Input is evaluated by the template engine, which usually leads to remote code execution.", "Do not build templates from user input; pass it as data."),
    "inyeccion-de-cabeceras": ("HTTP header injection (CRLF)", "CWE-113", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "Line breaks in the parameter create new response headers, which allows setting cookies, redirecting or splitting the response.", "Reject line breaks in values that end up in headers."),
    "lectura-de-ficheros": ("Path traversal: arbitrary file read", "CWE-22", _LEER, "An attacker can read files from the server, such as configuration and credentials.", "Resolve the path and check that it stays inside the allowed directory."),
    "redireccion-abierta": ("Open redirect", "CWE-601", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N", "A trusted link can send users to a site chosen by the attacker. It becomes serious when chained with OAuth or SSRF.", "Allow only relative paths or a closed list of destinations."),
    "cors": ("CORS misconfiguration: arbitrary origin with credentials", "CWE-942", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N", "Any website can read authenticated responses with the victim's session.", "Compare the Origin header with a closed list of domains."),
    "cabecera-host": ("The application trusts X-Forwarded-Host", "CWE-644", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", "The header controls links generated by the page. With a cache in front, or in password-reset e-mails, it can lead to account takeover.", "Use a fixed host name from the configuration."),
    "ssrf": ("Server-side request forgery (SSRF)", "CWE-918", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N", "The server requests whatever URL it is given. An attacker can use it to reach internal hosts and cloud metadata services that are not exposed to the internet.", "Allow only the destinations that are needed, validate the resolved IP address and do not follow redirects."),
    "log4shell": ("Log4Shell remote code execution (CVE-2021-44228)", "CWE-917", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "The application logs attacker-controlled text with a vulnerable Log4j version, which makes it load code from an address chosen by the attacker.", "Upgrade Log4j to 2.17.1 or later, including the copies bundled in third-party software."),
    "xss-ciego": ("Blind stored cross-site scripting (XSS)", "CWE-79", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N", "Submitted text is rendered without escaping on an internal page. An attacker can run JavaScript in the session of the staff member who reads it, often an administrator.", "Escape output for its HTML context on internal pages too."),
    "cache-envenenada": ("Web cache poisoning", "CWE-349", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:L/I:H/A:L", "A value the cache ignores changes the page, and the changed copy is then served to every other visitor. An attacker can redirect them or load code from another site.", "Include the value in the cache key, or stop using it to build the page."),
    "cache-indiscreta": ("Web cache deception", "CWE-524", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N", "A private page is served and cached when requested with a static-looking suffix. If a victim opens such a link, anyone can read their page from the cache afterwards.", "Return 404 for paths that do not exist and make the cache honour Cache-Control instead of the file extension."),
    "guion-sin-dueno": ("Script loaded from an unregistered domain", "CWE-829", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N", "The page loads JavaScript from a domain that does not exist in DNS. Whoever registers it can run code in the session of every visitor.", "Remove the script, or host it on your own site."),
    "paquete-sin-dueno": ("Dependency confusion: unclaimed npm package name", "CWE-427", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H", "The site is built with a package whose name nobody has registered on the public npm registry. If the build system also looks it up there, whoever registers the name can run code on build machines and in the published site.", "Register the name or the scope on npm, even as an empty package, and pin the registry used for each scope in .npmrc."),
    "parametro-escondido": ("Undocumented parameter exposes internal information", "CWE-215", _POCO, "The page honours a parameter that no link uses and changes its behaviour or reveals internal data.", "Remove the parameter from production or require authorisation."),
    "prohibido-saltado": ("Access control bypass on a restricted path", "CWE-863", _LEER, "The path answers 401 or 403, but the same content is served when the request is written differently, so the restriction can be bypassed by anyone.", "Enforce authorisation in the application itself, and make the proxy and the application normalise paths in the same way."),
    "cookie-insegura": ("Session cookie without protective attributes", "CWE-1004", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", "The cookie identifies a user and lacks protective attributes, which makes any other flaw worse.", "Set HttpOnly, Secure and SameSite=Lax."),
    "firma-adivinable": ("Credentials signed with a guessable key", "CWE-321", f"{_REMOTO}/C:H/I:H/A:N", "The signing key is publicly known, so anyone can forge a valid credential for any user, including administrators.", "Replace the key with a long random one, keep it out of the code and invalidate every issued credential."),
    "firma-sin-comprobar": ("JWT signature is not verified (authentication bypass)", "CWE-347", f"{_REMOTO}/C:H/I:H/A:N", "The server accepts a session token whose signature is missing or was made by someone else, so anyone can write a token for any user, including administrators, and take over the account.", "Verify the signature on every request with an algorithm and a key fixed on the server, never with the ones named in the token."),
    "datos-expuestos": ("Private data exposed without authentication", "CWE-200", _LEER, "Anyone can read other people's data from this address.", "Require authentication and return only the fields that are needed."),
    "permisos-entre-cuentas": ("Broken access control: one account reads another account's data (IDOR)", "CWE-639", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "The server checks that the user is logged in, but not that the record belongs to them.", "Check ownership of every record on the server."),
    "cabeceras": ("Missing security headers", "CWE-693", _NADA, "Browser protections are not enabled.", "Add Strict-Transport-Security, Content-Security-Policy, X-Content-Type-Options and Referrer-Policy."),
    # ---- lo que se deja a la vista ----
    "secreto-expuesto": ("Secret exposed in public content", "CWE-798", _LEER, "A credential is delivered to every visitor. It has not been tested.", "Revoke the credential and remove it from client-side code."),
    "env-expuesto": ("Public .env file", "CWE-538", _LEER, "The file holds the application's configuration, usually with credentials.", _BLOQUEAR),
    "credenciales-expuestas": ("Credentials file publicly accessible", "CWE-538", _LEER, "Anyone can download credentials.", _BLOQUEAR),
    "configuracion-expuesta": ("Configuration file publicly accessible", "CWE-538", _LEER, "The file reveals internal configuration and often credentials.", _BLOQUEAR),
    "git-expuesto": ("Downloadable .git repository", "CWE-538", _LEER, "The full source code and its history can be rebuilt, including secrets that were deleted later.", _BLOQUEAR),
    "repositorio-expuesto": ("Downloadable source repository", "CWE-538", _LEER, "The full source code and its history can be rebuilt.", _BLOQUEAR),
    "codigo-expuesto": ("Downloadable source code", "CWE-540", _LEER, "The server-side source code can be read.", _BLOQUEAR),
    "copia-expuesta": ("Downloadable backup", "CWE-530", _LEER, "A backup of the site can be downloaded, usually with source code and data.", _BLOQUEAR),
    "historial-expuesto": ("Public command history", "CWE-538", _LEER, "The history shows the commands that administrators typed, often with passwords.", _BLOQUEAR),
    "registro-expuesto": ("Public log file", "CWE-532", _POCO, "The log reveals internal paths, users and sometimes session tokens.", _BLOQUEAR),
    "volcado-de-memoria": ("Downloadable Java heap dump", "CWE-528", _LEER, "The memory of the application can be downloaded, with credentials and sessions of its users.", _BLOQUEAR),
    "ds-store": ("Public .DS_Store file", "CWE-538", _POCO, "It lists file names of the web directory.", "Delete the file and block it on the server."),
    "mapa-de-fuentes": ("Public source map", "CWE-540", _POCO, "The original source code can be rebuilt, with its comments and internal paths.", "Do not publish .map files in production."),
    "listado-de-directorio": ("Directory listing enabled", "CWE-548", _POCO, "The server lists every file of the folder.", "Disable directory listing."),
    "phpinfo": ("Public phpinfo() page", "CWE-200", _POCO, "It reveals versions, paths and environment variables.", "Delete the page."),
    "depurador-expuesto": ("Public debugging tool", "CWE-489", f"{_REMOTO}/C:H/I:L/A:N", "It shows internal requests, errors and sometimes sessions.", "Disable debugging in production."),
    "panel-expuesto": ("Public administration panel", "CWE-284", _POCO, "The login page of an administration tool is reachable from the Internet.", _CERRAR),
    "openapi": ("Public API definition", "CWE-200", _NADA, "It documents every API endpoint.", "Publish it only if intended."),
    "graphiql": ("Public GraphQL console", "CWE-200", _NADA, "It allows exploring the API from the browser.", "Disable the console in production."),
    "graphql-introspeccion": ("GraphQL introspection enabled", "CWE-200", _NADA, "The full schema of the API can be read.", "Disable introspection in production."),
    "actuator": ("Spring Boot Actuator reveals its configuration", "CWE-215", _LEER, "Internal endpoints expose configuration and environment.", "Expose only /health and require authentication for the rest."),
    "actuator-indice": ("Spring Boot Actuator index accessible", "CWE-215", _POCO, "It lists the internal endpoints.", "Expose only /health and require authentication for the rest."),
    "metricas": ("Public internal metrics", "CWE-200", _POCO, "They reveal routes, volumes and internal names.", _CERRAR),
    "server-status": ("Public internal server status", "CWE-200", _POCO, "It shows the requests and IP addresses of other users in real time.", _CERRAR),
    "estado-nginx": ("Public nginx status page", "CWE-200", _NADA, "It shows connection counters.", _CERRAR),
    "usuarios-wordpress": ("WordPress user enumeration", "CWE-203", _POCO, "User names can be listed.", "Restrict /wp-json/wp/v2/users and ?author=."),
    "crossdomain": ("crossdomain.xml allows any origin", "CWE-942", _NADA, "Old plug-ins from any site may read its content.", "Restrict the file to your own domains or delete it."),
    # ---- red ----
    "servicio-expuesto": ("Sensitive service reachable from the network", "CWE-284", _POCO, "A service that should be internal answers to anyone.", _CERRAR),
    "servicio-sin-autenticar": ("Service without authentication", "CWE-306", _TODO, "Anyone can use the service without credentials.", _CERRAR),
    "carpeta-compartida": ("Shared folder readable by anyone", "CWE-732", _LEER, "The files of the share can be read without an account.", "Require an account and grant access only to those who need it."),
    "fichero-delicado": ("Sensitive files readable by anyone", "CWE-732", _LEER, "Files that usually hold credentials or personal data can be read.", "Restrict the share and rotate any credential the files contained."),
    "posible-contrasena": ("Password written in a public place", "CWE-522", _LEER, "What looks like a password is written where anyone can read it. It has not been tested.", "Change the password and delete it from there."),
    "usuarios-a-la-vista": ("User enumeration through SMTP", "CWE-204", _POCO, "The server confirms which users exist.", "Disable VRFY and EXPN and answer the same for every recipient."),
    "correo-abierto": ("Open mail relay", "CWE-441", f"{_REMOTO}/C:N/I:H/A:L", "Anyone can send mail through the server, impersonating any address.", "Relay only for authenticated users."),
    "smb-antiguo": ("SMBv1 enabled", "CWE-1104", _POCO, "The protocol abused by WannaCry is still accepted.", "Disable SMBv1."),
    "smb-sin-firma": ("SMB signing not required", "CWE-347", "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", "Authentication can be relayed to this host.", "Require SMB signing."),
    "smb-anonimo": ("Anonymous SMB enumeration", "CWE-306", _POCO, "Users and groups can be listed without an account.", "Restrict anonymous access (RestrictAnonymous)."),
    "ldap-anonimo": ("Anonymous LDAP access", "CWE-306", _POCO, "The directory can be read without an account.", "Disable anonymous binds."),
    "rdp-sin-nla": ("RDP without Network Level Authentication", "CWE-306", _POCO, "The login screen is shown before authentication, which exposes more attack surface.", "Require Network Level Authentication."),
    "kerberos-sin-comprobar": ("Kerberos accounts without pre-authentication (AS-REP roasting)", "CWE-522", _LEER, "Anyone can obtain a hash of the account's password and crack it offline.", "Require Kerberos pre-authentication and set a long password."),
    "vpn-modo-agresivo": ("VPN aggressive mode discloses the pre-shared key hash", "CWE-326", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", "The hash can be cracked offline to join the VPN.", "Use IKEv2 or main mode with certificates."),
    "fallo-de-nmap": ("Known vulnerability confirmed by nmap", "CWE-1395", _TODO, "The service is affected by a published vulnerability.", "Install the vendor's update."),
    "version-vulnerable": ("Outdated software with known vulnerabilities", "CWE-1395", _TODO, "The announced version is affected by published vulnerabilities. Distributions may have patched it without changing the version.", "Update to a fixed version."),
    # ---- nombres y certificados ----
    "toma-de-subdominio": ("Subdomain takeover", "CWE-350", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N", "The name points to an unclaimed third-party resource. Whoever claims it controls the subdomain.", "Delete the CNAME record or recreate the resource."),
    "transferencia-de-zona": ("DNS zone transfer allowed", "CWE-200", _POCO, "The server hands over every name of the zone.", "Allow transfers only to the secondary servers."),
    "dns-interno": ("Public DNS reveals an internal address", "CWE-200", _NADA, "It helps to map the internal network.", "Move the record to an internal DNS server."),
    "correo-suplantable": ("The domain allows e-mail spoofing", "CWE-290", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N", "Mail that claims to come from the domain can be delivered.", "Publish SPF, DKIM and a DMARC policy of quarantine or reject."),
    "certificado": ("TLS certificate problem", "CWE-295", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", "Browsers cannot verify who they are talking to.", "Install a valid certificate and renew it automatically."),
    "tls-obsoleto": ("Obsolete TLS version accepted", "CWE-327", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", "The server accepts a protocol version that has been withdrawn.", "Accept only TLS 1.2 and 1.3."),
}

# Lo que puede decir «Prueba» y cómo se dice en inglés. En «{}» va lo que puso el objetivo, que se queda como está; en «{ }», otra de estas frases.
_FRASES = (
    ("{ }; en un navegador de verdad se ejecutó", "{}; it ran in a real browser"),
    ("{ }; en un navegador no se ejecutó con las pruebas de siempre", "{}; it did not run in a browser with the usual payloads"),
    ("{ }, pero hay una Content-Security-Policy que puede frenarlo", "{}, but there is a Content-Security-Policy that may stop it"),
    ("en un navegador de verdad se ejecutó: salió el aviso que se le puso", "it ran in a real browser: the injected alert popped up"),
    ("en un navegador de verdad, la propiedad inventada apareció en Object.prototype", "in a real browser, the made-up property appeared on Object.prototype"),
    ("se refleja sin escapar en el HTML: {}", "reflected unescaped in the HTML: {}"),
    ("se refleja y cierra las comillas de un atributo: {}", "reflected, and it closes the quotes of an attribute: {}"),
    ("una etiqueta inventada, enviada desde {}, sale sin escapar en la página. Repetido dos veces con marcas distintas", "a made-up tag, submitted from {}, is rendered unescaped on the page. Repeated twice with different markers"),
    ("con una comilla: «{}»; con dos, la página vuelve a funcionar", "with one single quote: “{}”; with two, the page works again"),
    ("con una comilla: «{}»", "with one single quote: “{}”"),
    ("con una comilla sale un error de la base de datos: «{}»; con dos, no", "one single quote triggers a database error: “{}”; two do not"),
    ("con una condición verdadera ({}) la página no cambia; con la falsa ({}) es otra. Repetido {} veces con números distintos",
     "a true condition ({}) leaves the page unchanged; a false one ({}) changes it. Repeated {} times with different numbers"),
    ("la página tarda justo lo que se le pide ({}): {}", "the response takes exactly as long as requested ({}): {}"),
    ("la página tarda justo lo que se le pide: {}", "the response takes exactly as long as requested: {}"),
    ("{}[$eq] con el valor de siempre da la misma página; con otro valor, o con un operador que no existe, da otra",
     "{}[$eq] with the usual value returns the same page; with another value, or with an operator that does not exist, it returns a different one"),
    ("se le mandó calcular la suma {} y la página enseña {}", "it was told to work out {} and the page shows {}"),
    ("{} se convirtió en {}", "{} became {}"),
    ("primera línea leída: {}", "first line read: {}"),
    ("el servidor devolvió la cabecera inventada {}", "the server returned the made-up header {}"),
    ("carga un script de {}, y {} da NXDOMAIN", "it loads a script from {}, and {} returns NXDOMAIN"),
    ("{}; la página dice «{}»", "{}; the page says “{}”"),
    ("en el código sale {}, y npm dice que nadie tiene «{}»", "the code uses {}, and npm says nobody owns “{}”"),
    ("en el código sale {}, y npm dice que no existe «{}»", "the code uses {}, and npm says “{}” does not exist"),
    ("{} abrió por {} una dirección de este equipo que solo iba en esa petición y dice ser «{}»", "{} requested over {} an address of the tester's machine that was only sent in that request, and identifies itself as “{}”"),
    ("{} abrió por {} una dirección de este equipo que solo iba en esa petición", "{} requested over {} an address of the tester's machine that was only sent in that request"),
    ("nuclei puso ahí una dirección suya y el servidor la abrió por HTTP", "nuclei supplied an address of its own there and the server requested it over HTTP"),
    ("plantilla {}; { }", "template {}; {}"),
    ("acertó con «{}»; { }", "matched “{}”; {}"),
    ("acertó con «{}»", "matched “{}”"),
    ("leyó: {}; { }", "read: {}; {}"),
    ("leyó: {}", "read: {}"),
    ("contestó {} con la página «{}»; { }", "answered {} with the page “{}”; {}"),
    ("contestó {} con {} bytes de tipo {}; { }", "answered {} with {} bytes of type {}; {}"),
    ("contestó {}; { }", "answered {}; {}"),
    ("contestó {} con la página «{}»", "answered {} with the page “{}”"),
    ("contestó {} con {} bytes de tipo {}", "answered {} with {} bytes of type {}"),
    ("contestó {}", "answered {}"),
    ("completo en secretos.jsonl", "masked here, the tester has the full value"),
    ("plantilla {}; {}", "template {}; {}"),
    ("plantilla {}", "template {}"),
    # ---- cuentas y permisos ----
    ("el sitio solo se la enseña a la cuenta {}, y con la cuenta {} se abre igual; sin entrar { }, y con una dirección inventada no sale",
     "the site only links it for account {}, yet account {} opens it too; without logging in {}, and a made-up address does not return it"),
    ("contesta mandando a otra página", "it redirects elsewhere"),
    ("contesta {}", "it returns {}"),
    ("no contesta", "it does not answer"),
    ("sin mandar ninguna sesión sale lo mismo que con la cuenta, datos personales incluidos", "without any session the response is the same as with the account, personal data included"),
    ("sin mandar ninguna sesión sale lo mismo que con la cuenta, con su nombre", "without any session the response is the same as with the account, including its name"),
    ("{ }, la página de la cuenta {} se sigue abriendo; sin el token, no", "{}, the page of account {} still opens; without the token, it does not"),
    ("con la firma cambiada por otra al azar", "with the signature replaced by a random one"),
    ("sin firma y diciendo que no la lleva («alg»: «{}»)", "with no signature and “alg” set to “{}”"),
    ("firmado con una clave vacía, la del fichero /dev/null que se le pone en «kid»", "signed with an empty key, the one in /dev/null, which “kid” points to"),
    ("firmado con la clave pública del sitio, como si fuera una secreta", "signed with the site's public key, as if it were a shared secret"),
    ("firmado con una clave inventada que va escrita dentro del propio token («jwk»)", "signed with a made-up key that travels inside the token itself (“jwk”)"),
    ("{ }, firmado con «{}», una clave de las que prueba todo el mundo: {}", "{}, signed with “{}”, a key from every common wordlist: {}"),
    ("sesión de Flask", "Flask session"),
    ("cookie de Express", "Express cookie"),
    ("JWT sin firma, sin firmar: {}", "unsigned JWT: {}"),
    ("{} contesta {}; { }, { }. Con lo mismo se abren {}", "{} returns {}; {}, {}. The same trick also opens {}"),
    ("{} contesta {}; { }, { }", "{} returns {}; {}, {}"),
    ("escribiendo la dirección como en { }", "writing the address as {}"),
    ("una codificada", "a URL-encoded one"),
    ("con la cabecera {}", "with the {} header"),
    ("diciendo que se viene de dentro ({})", "claiming to come from the inside ({})"),
    ("diciendo que se viene de dentro", "claiming to come from the inside"),
    ("en la versión {} de la API", "in version {} of the API"),
    ("200 y { } («{}»)", "200 and {} (“{}”)"),
    ("200 y { }", "200 and {}"),
    # ---- caché ----
    ("tras pedirla con {}: {}, ese nombre sale en { } también sin mandar la cabecera. Se probó en una dirección inventada: la de verdad no se ha tocado",
     "after one request with {}: {}, that name shows up in {} even without sending the header. Tested on a made-up address: the real one was not touched"),
    ("tras pedirla con {}, esa marca sale también sin mandarlo, con < y comillas sin escapar. Se probó en una dirección inventada: la de verdad no se ha tocado",
     "after one request with {}, that marker shows up even without sending it, with < and quotes unescaped. Tested on a made-up address: the real one was not touched"),
    ("tras pedirla con {}, esa marca sale también sin mandarlo. Se probó en una dirección inventada: la de verdad no se ha tocado",
     "after one request with {}, that marker shows up even without sending it. Tested on a made-up address: the real one was not touched"),
    ("la cuenta A abrió su página con un final inventado en .css y, después, sin ninguna sesión salió lo mismo; con otro final que nadie había pedido no sale",
     "account A opened its page with a made-up .css ending and, afterwards, the same content was served without any session; with another ending that nobody had requested, it is not"),
    ("{} aparece en { }", "{} shows up in {}"),
    ("el contenido", "the body"),
    ("la redirección", "the redirect"),
    # ---- lo que se sube ----
    ("{ }. Está en {}, y se subió como «{}», de tipo {}", "{}. It is at {}, and was uploaded as “{}” with type {}"),
    ("el fichero subido multiplicó dos números: salió {}", "the uploaded file multiplied two numbers and printed {}"),
    ("el fichero subido se abre como una página más", "the uploaded file opens as just another page"),
    ("un fichero de texto se subió y se leyó después, igual que se mandó", "a text file was uploaded and then read back exactly as sent"),
    # ---- lo que está a la vista ----
    ("la respuesta trae { }. Aquí no se guarda ninguno", "the response includes {}. None of them was stored"),
    ("{ }; delicadas: ninguna evidente (valores omitidos)", "{}; none obviously sensitive (values omitted)"),
    ("{ }; delicadas: {} (valores omitidos)", "{}; sensitive: {} (values omitted)"),
    ("{ } con el formato esperado (contenido omitido porque puede incluir secretos)", "{} in the expected format (content omitted because it may include secrets)"),
    ("formato {} verificado, { }", "{} format verified, {}"),
    ("{}; completo en secretos.jsonl", "{}; masked here, the tester has the full value"),
    ("{ }, por ejemplo: {}", "{}, for example: {}"),
    ("la página copia lo que se le manda en él", "the page echoes whatever is sent in it"),
    ("con él, la página dice otra cosa", "with it, the page says something else"),
    ("enseña cómo es por dentro: {}", "it reveals internal details: {}"),
    ("enseña { }: {}", "it reveals {}: {}"),
    ("le falta { }: { }", "it lacks {}: {}"),
    ("la puede leer cualquier script de la página", "any script on the page can read it"),
    ("puede viajar sin cifrar", "it can travel unencrypted"),
    ("otras webs pueden hacer que se mande", "other sites can cause it to be sent"),
    ("HttpOnly", "HttpOnly"), ("Secure", "Secure"), ("SameSite", "SameSite"),
    # ---- nombres, certificados y servicios ----
    ("{} (no se ha tocado: añade la IP al alcance si es intencionado)", "{} (not touched: the address is out of scope)"),
    ("SPF: { }; DMARC: { }", "SPF: {}; DMARC: {}"),
    ("no hay", "none"),
    ("CN={}; emisor {}; caduca {}", "CN={}; issuer {}; expires {}"),
    ("negoció {}", "it negotiated {}"),
    ("{}, firma no obligatoria", "{}, signing not required"),
    ("Acepta «NT LM 0.12»", "It accepts “NT LM 0.12”"),
    ("VRFY root lo acepta y a uno inventado lo rechaza", "VRFY root is accepted and a made-up user is rejected"),
    ("MAIL FROM:<ojo@example.com> y RCPT TO:<ojo@example.org> aceptados", "MAIL FROM:<ojo@example.com> and RCPT TO:<ojo@example.org> accepted"),
    ("Se pudo escribir en: {}", "Writable: {}"),
    ("Usuarios: {}", "Users: {}"),
    ("Bases: {}", "Databases: {}"),
    ("Acepta a root con la contraseña vacía ({})", "It accepts root with an empty password ({})"),
    ("Acepta al usuario postgres sin pedir contraseña", "It accepts the postgres user without asking for a password"),
    ("Acepta un programa nuevo sin pedir permiso", "It accepts a new client without asking for permission"),
    ("Acepta entrar solo con TLS", "It accepts plain TLS, without Network Level Authentication"),
    ("Contesta al saludo «JDWP-Handshake»", "It answers the “JDWP-Handshake” greeting"),
    ("{}, formas de entrar: {} (1 es sin contraseña)", "{}, security types: {} (1 means no password)"),
    ("{}/udp contesta modo agresivo, se presenta como {}. Identidad: {}", "{}/udp answers in aggressive mode and identifies itself as {}. Identity: {}"),
    ("{}/udp contesta modo agresivo", "{}/udp answers in aggressive mode"),
    ("{}/udp contesta {} acepta entrar sin contraseña", "{}/udp answers {} and accepts logins without a password"),
    ("{}/udp contesta {}", "{}/udp answers {}"),
    ("{}/udp contesta", "{}/udp answers"),
    *((f"{{}}: {es}{nota}", f"{{}}: {en}{nota}") for nota in ("", " ({})") for es, en in (("sin acceso", "no access"), ("lectura", "read"), ("lectura y escritura", "read and write"), ("escritura", "write"))),
    *((f"SNMP: {es}: {{}}", f"SNMP: {en}: {{}}") for es, en in (
        ("argumentos de los programas", "program arguments"), ("programas en marcha", "running programs"), ("programas instalados", "installed programs"), ("salida de órdenes propias", "output of custom commands"),
        ("contacto, nombre y lugar", "contact, name and location"), ("direcciones del equipo", "addresses of the machine"), ("carpetas compartidas", "shared folders"))),
    # ---- ficheros con mala pinta ----
    *((f"{{}} ({es})", f"{{}} ({en})") for es, en in (
        ("su nombre habla de contraseñas", "its name suggests passwords"), ("copia de seguridad", "backup"), ("suele llevar contraseñas de Windows (instalación desatendida o directivas)", "usually holds Windows passwords (unattended install or group policies)"),
        ("guarda las cuentas de Windows", "holds the Windows accounts"), ("configuración con contraseñas", "configuration with passwords"), ("clave privada", "private key"), ("contraseñas guardadas por el navegador", "passwords saved by the browser"),
        ("historial de órdenes", "command history"), ("caja de contraseñas", "password vault"), ("clave privada o certificado con ella", "private key, or certificate that includes it"), ("acceso guardado a otro equipo", "saved access to another machine"),
        ("base de datos o copia de seguridad", "database or backup"), ("disco entero de un equipo", "full disk image of a machine"), ("correo guardado", "stored e-mail"),
        ("programa o guion propio, que a veces lleva contraseñas dentro", "in-house program or script, which sometimes contains passwords"))),
    ("y {} más", "and {} more"),
    ("Completas en secretos.jsonl", "Masked here: the tester has the full values"),
    ("Completos en secretos.jsonl", "Masked here: the tester has the full values"),
)
# En la lista de vulnerabilidades conocidas el resumen de cada una ya viene en inglés: solo se cambia lo que se le añade.
_DE_LOS_CVE = tuple((re.compile(es), en) for es, en in (
    (r"(\(\d[\d.]{0,4}), explotada en ataques reales\)", r"\1, exploited in real attacks)"), (r"(\(\d[\d.]{0,4}), con exploit publicado", r"\1, public exploit available"),
    (r"(\(\d[\d.]{0,4}(?:, public exploit available)?), (\d{1,3}) % de probabilidad de ataque en 30 días\)", r"\1, \2% chance of attack within 30 days)"), (r" … y (\d{1,4}) más$", r" … and \1 more")))
_DE_LOS_LUGARES = tuple((re.compile(es), en) for es, en in ((r" y (\d{1,4}) sitios más", r" and \1 more sites"), (r" como «([^»]{1,200})»$", r" as “\1”")))
_TAPADO = re.compile(r"(•\S{2} )\((\d{1,6}) caracteres\)")  # como lo escribe `enmascarar`
_ABIERTO = re.compile(r"(\S{1,60}:\d{1,5}) abierto(?= |$)")
# El detalle que solo dice el título, y cómo se dice.
_TITULOS = ("Secreto en contenido público: {}", "Certificado con problemas: {}", "{} atiende por UDP sin autenticación", "{} atiende sin autenticación", "{} deja entrar sin contraseña", "{} atiende a la palabra de fábrica «{}»", "Gestión remota {} accesible",
            "{} accesible: entrega ficheros sin preguntar quién los pide", "Servicio sensible a la vista en la red: {}", "Servicio sensible accesible desde internet: {}", "Acepta {}, una versión retirada")
_DETALLES = {
    "clave de acceso de AWS": "AWS access key", "clave secreta de AWS": "AWS secret key", "clave de API de Google": "Google API key", "secreto OAuth de Google": "Google OAuth secret", "token de GitHub": "GitHub token", "token de GitLab": "GitLab token",
    "token de Slack": "Slack token", "webhook de Slack": "Slack webhook", "clave secreta de Stripe": "Stripe secret key", "clave de SendGrid": "SendGrid key", "clave de Mailgun": "Mailgun key", "token de npm": "npm token", "clave de un proveedor de IA": "AI provider key",
    "token de bot de Telegram": "Telegram bot token", "clave privada": "private key", "cadena de conexión con contraseña": "connection string with password", "URL con usuario y contraseña": "URL with user and password",
    "caducado": "expired", "autofirmado": "self-signed", "caduca en menos de 14 días": "expires in less than 14 days", "cadena incompleta": "incomplete chain", "nombre no coincide": "name mismatch",
}
_CUANTOS = {
    "correo": "email address", "correos": "email addresses", "teléfono": "phone number", "teléfonos": "phone numbers", "documento de identidad": "identity document", "documentos de identidad": "identity documents",
    "cuenta de banco": "bank account", "cuentas de banco": "bank accounts", "tarjeta de pago": "payment card", "tarjetas de pago": "payment cards", "contraseña o su resumen": "password or its hash",
    "contraseñas o sus resúmenes": "passwords or their hashes", "variable": "variable", "variables": "variables", "clave": "secret", "claves": "secrets", "tipos": "types", "fichero": "file", "ficheros": "files",
    "registros": "records", "byte": "byte", "bytes": "bytes",
}


def prueba_en_ingles(texto: str) -> str | None:
    """Lo mismo en inglés. Nada, si no es una frase del programa o no se sabe decir entera."""
    if "\n" in texto:
        renglones = [prueba_en_ingles(r) or (None if ESPANOL.search(r) else r) for r in texto.split("\n")]
        return None if None in renglones else "\n".join(renglones)
    if _ABIERTO.match(texto):
        return _ABIERTO.sub(r"\1 open", texto, count=1)
    lista, visto, lugares = texto.rpartition("; visto en ")
    if visto:
        return f"{_cambiar(_DE_LOS_CVE, lista)}; seen at {_cambiar(_DE_LOS_LUGARES, lugares)}"
    for es, en in _FRASES:
        if (huecos := _huecos(es, texto)) is not None and None not in (dichos := [_nuestro(x) if propio else x for x, propio in huecos]):
            return _TAPADO.sub(r"\1(\2 characters)", en.format(*dichos))
    return None


def titulo_en_ingles(h: Hallazgo) -> str:
    """El de su tipo, con el detalle que solo diga el título: qué clave es, qué programa, qué le pasa al certificado."""
    if h.tipo not in INGLES:
        return h.titulo
    detalle = h.parametro if h.tipo == "version-vulnerable" else next((huecos[0][0] for molde in _TITULOS if (huecos := _huecos(molde, h.titulo))), "")
    return INGLES[h.tipo][0] + (f": {_DETALLES.get(detalle, detalle)}" if detalle else "")


def _nuestro(texto: str) -> str | None:
    """Un trozo que también es del programa: una cantidad, otra frase o varias seguidas."""
    cuantos, _, cosas = texto.partition(" ")
    if cuantos.isdecimal() and cosas in _CUANTOS:
        return f"{cuantos} {_CUANTOS[cosas]}"
    if en := prueba_en_ingles(texto):
        return en
    for junta, y in (("; ", "; "), (", ", ", "), (" y ", " and ")):
        if junta in texto and all(partes := [_nuestro(p) for p in texto.split(junta)]):
            return y.join(partes)
    return None if ESPANOL.search(texto) else texto


def _cambiar(tabla: tuple[tuple[re.Pattern, str], ...], texto: str) -> str:
    for es, en in tabla:
        texto = es.sub(en, texto)
    return texto


def _huecos(molde: str, texto: str) -> list[tuple[str, bool]] | None:
    """Lo que hay en cada hueco y si es del programa, cuando el texto está hecho con ese molde."""
    primero, *medios = _HUECO.split(molde)
    if not medios:
        return [] if texto == molde else None
    ultimo = medios.pop()
    desde, hasta = len(primero), len(texto) - len(ultimo)
    if not texto.startswith(primero) or not texto.endswith(ultimo):
        return None
    trozos = []
    for medio in medios:
        if (donde := texto.find(medio, desde, hasta)) < 0:
            return None
        trozos.append(texto[desde:donde])
        desde = donde + len(medio)
    return list(zip([*trozos, texto[desde:hasta]], [h == "{ }" for h in _HUECO.findall(molde)])) if desde <= hasta else None
