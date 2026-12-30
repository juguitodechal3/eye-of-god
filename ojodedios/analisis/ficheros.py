"""Qué ficheros merece la pena abrir, solo por cómo se llaman, y qué dicen los que se abren."""

from __future__ import annotations

import html
import io
import re
import zipfile

_PALABRAS = re.compile(r"[^\W\d_]+")
_SECRETAS = {"password", "passwords", "passwd", "pass", "pwd", "pwds", "contraseña", "contraseñas", "contrasena", "contrasenas", "clave", "claves", "credential",
             "credentials", "credencial", "credenciales", "creds", "secret", "secrets", "secreto", "secretos", "shadow", "logins"}
_DE_COPIA = {"backup", "backups", "bak", "bkp", "copia", "copias", "respaldo", "respaldos", "dump", "old", "viejo"}
_COMPRIMIDOS = (".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".cab", ".img", ".iso")
_NOMBRES = {
    "suele llevar contraseñas de Windows (instalación desatendida o directivas)": {
        "unattend.xml", "autounattend.xml", "sysprep.xml", "sysprep.inf", "unattended.xml", "groups.xml", "services.xml", "scheduledtasks.xml", "datasources.xml", "drives.xml"},
    "guarda las cuentas de Windows": {"sam", "security", "system", "ntds.dit", "sam.bak", "system.bak", "security.bak", "sam.save", "system.save", "security.save"},
    "configuración con contraseñas": {
        "web.config", "wp-config.php", "config.php", "configuration.php", "settings.php", "settings.py", "local_settings.py", "database.yml", "appsettings.json", "application.properties",
        "application.yml", "tomcat-users.xml", "credentials.xml", "docker-compose.yml", ".env", ".htpasswd", ".netrc", ".pgpass", ".my.cnf", ".git-credentials", ".npmrc", ".dockercfg", ".s3cfg",
        "my.cnf", "smb.conf", "winscp.ini", "sitemanager.xml", "recentservers.xml", "startup-config", "running-config", "mremoteng.xml", "confcons.xml"},
    "clave privada": {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "authorized_keys"},
    "contraseñas guardadas por el navegador": {"logins.json", "key4.db", "key3.db", "login data"},
    "historial de órdenes": {".bash_history", ".zsh_history", ".mysql_history", ".psql_history", "consolehost_history.txt"},
}
_FINALES = {
    "caja de contraseñas": (".kdbx", ".kdb", ".psafe3", ".1pif", ".opvault", ".keychain", ".keychain-db", ".enpassdbsync"),
    "clave privada o certificado con ella": (".pem", ".key", ".pfx", ".p12", ".ppk", ".jks", ".keystore", ".gpg", ".pgp", ".kirbi", ".ccache", ".keytab"),
    "acceso guardado a otro equipo": (".rdp", ".rdg", ".ovpn", ".vnc", ".remmina"),
    "base de datos o copia de seguridad": (".bak", ".backup", ".sql", ".sql.gz", ".sql.zip", ".dump", ".mdb", ".accdb", ".sqlite", ".sqlite3", ".db", ".mdf", ".ldf", ".old"),
    "disco entero de un equipo": (".vhd", ".vhdx", ".vmdk", ".vdi", ".qcow2", ".vmem", ".wim", ".dmp", ".mdmp"),
    "correo guardado": (".pst", ".ost", ".eml", ".msg", ".mbox"),
    "programa o guion propio, que a veces lleva contraseñas dentro": (".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".kix", ".sh", ".py", ".jar", ".war", ".dll.config", ".exe.config"),
}


def sospecha(ruta: str) -> str:
    """Por qué merece la pena abrirlo. Vacío si no hay motivo."""
    nombre = re.split(r"[\\/]", ruta)[-1].lower()
    for motivo, nombres in _NOMBRES.items():
        if nombre in nombres:
            return motivo
    palabras = {*_PALABRAS.findall(nombre)}
    if palabras & _SECRETAS:
        return "su nombre habla de contraseñas"
    for motivo, finales in _FINALES.items():
        if nombre.endswith(finales):
            return motivo
    return "copia de seguridad" if palabras & _DE_COPIA and nombre.endswith(_COMPRIMIDOS) else ""


# ---- lo que llevan dentro ---------------------------------------------------

LARGO = 2_000_000  # de cada parte de un documento, ya descomprimida
_CON_TEXTO = re.compile(r"word/document\d*\.xml|xl/sharedStrings\.xml|ppt/slides/slide\d+\.xml|content\.xml")
_RENGLON = re.compile(r"</(?:w:p|si|a:p|text:p|text:h|table:table-row)>|<(?:w:br|text:line-break)\b[^>]*>")
_DE_MANDO = bytes({*range(32)} - {*b"\t\n\r\f\x1b"})


def leer_texto(datos: bytes, nombre: str = "") -> str:
    """Lo que una persona leería al abrirlo. Vacío si no es texto ni un documento de oficina."""
    if datos.startswith(b"PK\3\4"):
        return _de_oficina(datos)
    if datos.startswith((b"\xff\xfe", b"\xfe\xff")):
        return datos.decode("utf-16", "replace")
    if sum(map(datos.count, _DE_MANDO)) * 20 > len(datos):
        return ""
    try:
        return datos.decode("utf-8-sig")
    except UnicodeDecodeError:
        return datos.decode("cp1252", "replace")


def _de_oficina(datos: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(datos)) as z:
            partes = []
            for nombre in [n for n in z.namelist() if _CON_TEXTO.fullmatch(n)][:30]:
                with z.open(nombre) as parte:
                    partes.append(parte.read(LARGO).decode("utf-8", "replace"))
                if sum(map(len, partes)) > LARGO:
                    break
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError, EOFError, ValueError):
        return ""
    texto = html.unescape(re.sub(r"<[^<>]*>", "", _RENGLON.sub("\n", "\n".join(partes))))
    return "\n".join(r.strip() for r in texto.splitlines() if r.strip())
