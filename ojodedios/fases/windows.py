"""Lo que un Windows o un Samba cuenta de sí mismo, de su gente y de sus carpetas a quien no tiene cuenta."""

from __future__ import annotations

import base64
import contextlib
import json
import re
import struct
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from .. import externas
from ..alcance import dominio_registrable, es_ip
from ..modelo import cuenta, enumera, limpiar, para_pegar
from ..motor import Contexto
from ..protocolos import ber, dcerpc, kerberos as krb, ldap, ntlm, recibir, recibir_marco, smb as mensajes
from ..red import ErrorPeticion
from .comun import direccion_base, guardar_secreto
from .servicio import ABRIBLE, Servicio, para_smbclient

CORRIENTES = """administrator admin guest krbtgt administrador invitado root backup svc service svc_admin svc_backup backup_svc svc_sql svc_mssql mssql_svc sql_svc sqlsvc sqladmin
    svc_web web_svc websvc svc_iis svc_ldap ldap svc_apache apache svc_print svc_printer svc_deploy svc_winrm svc_tgs svc_helpdesk helpdesk svc_alfresco svc_int svc_ata svc_vmware
    svc_loanmgr fsmith support soporte it itadmin hr rrhh dev developer test tester prueba user usuario web webadmin ftp operator operador manager sales ventas info marketing finance
    intern trainee audit2020 sync monitor scanner jenkins tomcat oracle mysql postgres exchange sharepoint vpn remote audit security ansible nagios veeam zabbix""".split()
NOMBRES = Path("/usr/share/seclists/Usernames/Names/names.txt")
_SMB = ("microsoft-ds", "smb", "netbios-ssn", "netbios")
_SIN_GENTE = re.compile(r"(?i)(?:CN=(?:Configuration|Schema|monitor|config)|DC=(?:Domain|Forest)DnsZones)\b")
_PERSONAS = ldap.alguno(*(ldap.es("objectClass", clase) for clase in ("person", "posixAccount", "account")))
_DE_SITIO = {"memberof", "distinguishedname", "objectcategory", "objectclass", "member", "samaccountname", "userprincipalname", "name", "cn", "sn", "givenname", "displayname", "dn"}
_PIFIAS = (ErrorPeticion, OSError, ValueError, LookupError, struct.error)


def _se_presenta(s: Servicio, reto: dict, fuente: str) -> None:
    dominio = reto.get("dominio", "")
    s.equipo(reto.get("hora"), nombre=reto.get("nombre") or reto.get("equipo", ""), dominio=dominio if "." in dominio else "", sistema=reto.get("sistema", ""))
    for nombre in (reto.get("nombre", ""), dominio, reto.get("bosque", "")):  # el suyo, el del dominio y el del bosque de dominios
        s.se_llama(nombre, fuente)


# ---- SMB --------------------------------------------------------------------

def smb(s: Servicio) -> None:
    if s.puerto == 139 and "445" in s.ficha["puertos"]:
        return  # el mismo servicio, a la antigua

    @contextlib.contextmanager
    def sesion():
        with s.abrir() as c:
            if s.puerto == 139:
                c.sendall(mensajes.SESION)
                if recibir(c, 4)[0] != 0x82:
                    raise ValueError("no abre sesión")
            yield c

    ficha, reto, antiguo = {}, {}, False
    with contextlib.suppress(*_PIFIAS), sesion() as c:
        c.sendall(mensajes.negociar())
        ficha = mensajes.leer_negociacion(recibir_marco(c))
        c.sendall(mensajes.presentarse())
        reto = ntlm.leer_reto(recibir_marco(c))
    with contextlib.suppress(*_PIFIAS), sesion() as c:
        c.sendall(mensajes.negociar_antiguo())
        antiguo = mensajes.acepta_antiguo(recibir_marco(c))
    s.equipo(ficha.get("hora"), smb=ficha.get("dialecto", ""))
    _se_presenta(s, reto, "SMB")
    if antiguo:
        s.hallazgo("smb-antiguo", "Acepta SMB 1, la versión de WannaCry", "media",
                   descripcion="Es de 1983 y Microsoft la retiró por insegura. Si además le faltan los parches de 2017 (MS17-010), se entra sin contraseña.",
                   evidencia="Acepta «NT LM 0.12»", reproducir=f"nmap -Pn -p {s.puerto} --script smb-protocols,smb-vuln-ms17-010 {s.host}", remedio="Desactiva SMB 1.")
    if ficha and not ficha["firma"]:
        s.hallazgo("smb-sin-firma", "SMB no obliga a firmar los mensajes", "baja",
                   descripcion="Quien se ponga en medio, dentro de su red, puede entrar con la identidad de otro mientras este se conecta (NTLM relay).",
                   evidencia=f"SMB {ficha['dialecto']}, firma no obligatoria", reproducir=f"nmap -Pn -p {s.puerto} --script smb2-security-mode {s.host}", remedio="Exige la firma en todos los equipos.")


def con_programas(ctx: Contexto, abiertos: list[Servicio], mirar: Callable) -> None:
    """Carpetas y usuarios, con smbmap, smbclient, enum4linux-ng y netexec."""
    compartidos = {s.ip: s for s in sorted(abiertos, key=lambda s: s.puerto) if s.nombre.lower() in _SMB or s.puerto in (139, 445)}  # el 445 gana al 139
    if not compartidos:
        return
    faltan = [p for p in ("smbmap", "smbclient", "enum4linux-ng", "netexec") if not ctx.opciones.externas or not externas.instalada(p)]
    if sin := [p for p in faltan if p != "netexec" and (p == "smbclient" or "netexec" in faltan)]:  # netexec hace lo de los otros dos
        ctx.nota(f"Sin {enumera(sin)}: de los equipos con SMB no se han mirado {'las carpetas ni los usuarios' if len(sin) == 3 else 'todas las carpetas o los usuarios'}.")
    tareas = [(Servicio(ctx, s.ip, s.host, s.puerto, "SMB", programa), como) for s in compartidos.values()
              for programa, como in (("smbmap", _carpetas), ("enum4linux-ng", _gente)) if programa not in faltan]
    for _ in ctx.paralelo(lambda t: mirar(*t), tareas, 6, "carpetas y usuarios de Windows"):
        pass
    if "netexec" in faltan:
        return
    repaso = [Servicio(ctx, s.ip, s.host, s.puerto, "SMB", "netexec") for s in compartidos.values()]  # el último, para no repetir lo que ya se sabe
    for _ in ctx.paralelo(lambda s: mirar(s, _netexec), repaso, 6, "repaso de los Windows con netexec"):
        pass


_DE_SERIE = ("IPC$", "PRINT$")  # están en todos: no cuentan como carpeta abierta
_PERMISOS = {"NO ACCESS": "sin acceso", "READ ONLY": "lectura", "READ, WRITE": "lectura y escritura", "WRITE ONLY": "escritura"}


def _carpetas(s: Servicio) -> None:
    for usuario in ("", "guest"):  # sin decir quién se es, y como invitado
        orden = ["smbmap", "-H", s.ip, "-P", str(s.puerto), "-u", usuario, "-p", "", "--no-banner", "--no-color", "--no-update", *([] if s.ctx.se_toca(s.ip) else ["--no-write-check"])]
        vistas = re.findall(r"^\t([^\t\n]*[^\t\n ])[ ]*\t(NO ACCESS|READ ONLY|READ, WRITE|WRITE ONLY)[ ]*\t?(.*)$", s.ctx.externa(orden, 120).texto, re.M)
        libres = [nombre for nombre, permiso, _ in vistas if permiso != "NO ACCESS" and nombre.upper() not in _DE_SERIE]
        if libres:
            break
    vistas = [(nombre, _PERMISOS[permiso], comentario.strip()) for nombre, permiso, comentario in vistas]
    for vista in vistas:
        s.carpeta(vista[0], "SMB", *vista[1:])
    if not libres:
        return
    _hay_carpetas(s, vistas, usuario)
    if not externas.instalada("smbclient"):
        return
    for carpeta in libres:
        orden = ["smbclient", "-N", "-U", f"{usuario}%", "-p", str(s.puerto), "-t", "20", f"//{s.ip}/{carpeta}", "-c", "recurse ON; ls"]
        dentro = ""
        for linea in s.ctx.externa(orden, 180).texto.splitlines():
            if linea.startswith("\\"):
                dentro = linea.strip("\\").replace("\\", "/") + "/"
            elif (m := re.match(r"  (.*?\S)\s+(?:([A-Z]+)\s+)?(\d+)  (\w{3} \w{3} [ \d]\d [\d:]{8} \d{4})$", linea)) and "D" not in (m[2] or ""):
                s.fichero("smb", f"{carpeta}/{dentro}{m[1]}", int(m[3]), m[4])

    def bajar(ruta: str) -> bytes:
        carpeta, _, dentro = ruta.partition("/")
        with tempfile.TemporaryDirectory(prefix="ojo-") as aqui:
            if not (get := para_smbclient(dentro, f"{aqui}/copia")):
                return b""
            s.ctx.externa(["smbclient", "-N", "-U", f"{usuario}%", "-p", str(s.puerto), "-t", "20", f"//{s.ip}/{carpeta}", "-c", get], 60, cabe=ABRIBLE)
            return Path(aqui, "copia").read_bytes()
    s.abrir_delicados(bajar)


def _hay_carpetas(s: Servicio, vistas: list[tuple[str, str, str]], usuario: str) -> None:
    """El fallo, si cualquiera llega a alguna: `vistas` es (nombre, permiso, comentario)."""
    libres = [nombre for nombre, permiso, _ in vistas if permiso != "sin acceso" and nombre.upper() not in _DE_SERIE]
    if not libres:
        return
    se_escribe = any("escritura" in permiso and nombre in libres for nombre, permiso, _ in vistas)
    s.hallazgo("carpeta-compartida", f"SMB deja {'escribir' if se_escribe else 'ver'} {cuenta(len(libres), 'carpeta', 'carpetas')} a cualquiera: {limpiar(', '.join(libres), 80)}",
               "alta" if se_escribe else "media",
               descripcion=f"Se llega {'como invitado' if usuario else 'sin cuenta'}. Suelen guardar copias de seguridad, configuraciones y documentos de dentro.",
               evidencia="\n".join(f"{nombre}: {permiso}" + (f" ({limpiar(nota, 100)})" if nota else "") for nombre, permiso, nota in vistas),
               reproducir=para_pegar(["smbclient", "-N", "-U", f"{usuario}%", f"//{s.host}/{libres[0]}"]), remedio="Comparte solo con quien haga falta y desactiva al invitado.")


def _gente(s: Servicio) -> None:
    with tempfile.TemporaryDirectory(prefix="ojo-") as carpeta:
        s.ctx.externa(["enum4linux-ng", "-A", "-R", "-oJ", f"{carpeta}/salida", s.ip], 420)
        datos = json.loads(Path(carpeta, "salida.json").read_text(encoding="utf-8", errors="replace"))
    usuarios = [u for u in (datos.get("users") or {}).values() if u.get("username") and not u["username"].endswith("$")]
    for u in usuarios:
        s.usuario(u["username"], u.get("description") or "")
    grupos = sorted({g["groupname"] for g in (datos.get("groups") or {}).values() if g.get("groupname")})
    s.apuntar("Grupos", grupos)
    s.apuntar("Política de contraseñas", [f"{k}: {v}" for parte in (datos.get("policy") or {}).values() if isinstance(parte, dict) for k, v in parte.items() if not isinstance(v, (dict, list))])
    for nombre, c in (datos.get("shares") or {}).items():
        s.carpeta(nombre, "SMB", "lectura" if (c.get("access") or {}).get("listing") == "ok" else "sin acceso", c.get("comment") or "")
    if (datos.get("sessions") or {}).get("null"):
        _hay_gente(s, [u["username"] for u in usuarios], grupos, f"enum4linux-ng -A -R {s.host}")


def _hay_gente(s: Servicio, usuarios: list[str], grupos: list[str], reproducir: str) -> None:
    if usuarios or grupos:
        s.hallazgo("smb-anonimo", f"Windows enseña {cuenta(len(usuarios), 'usuario', 'usuarios')} y {cuenta(len(grupos), 'grupo', 'grupos')} sin cuenta", "media",
                   descripcion="Con la lista de cuentas ya se sabe a quién probarle contraseñas, y cuántas veces antes de que se bloquee.",
                   evidencia=limpiar("Usuarios: " + ", ".join(usuarios), 600), reproducir=reproducir, remedio="Desactiva las sesiones anónimas (RestrictAnonymous).")


def _netexec(s: Servicio) -> None:
    """Lo mismo, preguntado de otra manera. Solo mira, sin cuenta y como invitado: ni prueba contraseñas, ni vuelca claves, ni ejecuta órdenes."""
    carpetas, gente, grupos, politica, quien = {}, {}, set(), [], ""
    with tempfile.TemporaryDirectory(prefix="ojo-") as casa:  # apunta lo que ve en una base de datos suya: que no se quede en la de quien lo usa
        entorno = {"NXC_PATH": f"{casa}/nxc", "TMPDIR": casa}
        Path(casa, "nxc").mkdir()
        mirar = _que_mirar(s.ctx.externa(["netexec", "smb", "--help"], 60, entorno=entorno).texto)
        if "--shares" not in mirar:
            s.ctx.nota("Este netexec crea ficheros de prueba al mirar las carpetas, y no se le ha dejado: actualízalo para que las mire sin tocar nada.")
        for usuario in ("", "guest"):
            orden = ["netexec", "smb", s.ip, "--port", str(s.puerto), "-u", usuario, "-p", "", *mirar]
            salida = s.ctx.externa(orden, 180, entorno=entorno)
            if queja := _queja_netexec(salida):
                s.ctx.nota(queja)
            if not re.search(r"^SMB\s", salida.texto, re.M):
                break
            vistas, personas, suyos, reglas = _leer_netexec(salida.texto)
            for nombre, permiso, comentario in vistas:
                if nombre not in carpetas or carpetas[nombre][0] == "sin acceso":
                    carpetas[nombre] = (permiso, comentario)
            gente, grupos, politica = dict(personas) | gente, grupos | set(suyos), politica or reglas
            quien = usuario
            if personas or any(permiso != "sin acceso" and nombre.upper() not in _DE_SERIE for nombre, permiso, _ in vistas):
                break
    for nombre, (permiso, comentario) in carpetas.items():
        s.carpeta(nombre, "SMB", permiso, comentario)
    for nombre, nota in gente.items():
        s.usuario(nombre, nota)
    s.apuntar("Grupos", sorted(grupos))
    s.apuntar("Política de contraseñas", politica)
    dichos = {h.tipo for h in list(s.ctx.estado.hallazgos.values()) if h.activo == s.activo}
    if "carpeta-compartida" not in dichos:
        _hay_carpetas(s, [(nombre, *resto) for nombre, resto in carpetas.items()], quien)
    if "smb-anonimo" not in dichos:
        _hay_gente(s, list(gente), sorted(grupos), para_pegar(["netexec", "smb", s.host, "--port", str(s.puerto), "-u", quien, "-p", "", *mirar]))


def _que_mirar(ayuda: str) -> list[str]:
    """Cada versión tiene sus opciones. Hasta la 1.5, mirar las carpetas crea y borra un fichero en cada una si no se le dice que no."""
    suyas = set(re.findall(r"--[a-z-]+", ayuda))
    sin_tocar = [o for o in ("--no-write-check", "--no-admin-check", "--no-progress") if o in suyas]
    return [*sin_tocar, *(["--shares"] if suyas & {"--no-write-check", "--file-write-check"} else []), "--users", "--local-groups", "--pass-pol"]


def _queja_netexec(salida: externas.Salida) -> str:
    if salida.agotada:
        return "netexec ha tardado demasiado con algún equipo y se ha cortado: puede faltar algo de ese Windows."
    if not salida.codigo or re.search(r"^SMB\s", salida.texto, re.M):
        return ""
    motivo = next((l for l in reversed(salida.error.splitlines()) if re.match(r"[\w.]*(?:Error|Exception)\b", l)), salida.error.strip()[-200:])
    return f"netexec no funciona en este equipo y no se ha usado. Reinstálalo o actualízalo. Dice: {limpiar(motivo, 200)}"


def _leer_netexec(texto: str) -> tuple[list[tuple[str, str, str]], list[tuple[str, str]], list[str], list[str]]:
    """Carpetas (nombre, permiso, comentario), gente (nombre, nota), grupos y política: cada parte lleva delante su título."""
    carpetas, gente, grupos, politica, parte = [], [], [], [], ""
    for linea in re.findall(r"^SMB\s+\S+\s+\d+\s+\S+[ ]+(\S.*)$", texto, re.M):
        if titulo := re.match(r"\[.\] (Enumerated shares|Enumerated local groups|Dumping password info)?|(-Username-)", linea):
            parte = titulo[1] or titulo[2] or ""
        elif parte == "Enumerated shares":
            if not re.match(r"(?:Share +Permissions|-----) ", linea):
                carpetas.append(_carpeta_netexec(linea))
        elif parte == "-Username-":
            m = re.search(r"(?:<never>|\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) +\d+", linea)  # cuándo cambió la contraseña y cuántas veces la ha fallado
            if m and (nombre := linea[:m.start()].strip()) and not nombre.endswith("$"):
                gente.append((nombre, linea[m.end():].strip()))
        elif parte == "Enumerated local groups":
            grupos += re.findall(r"^\d+ - (.+?)\s*$", linea)
        elif parte and ": " in linea:
            politica.append(linea.strip())
    return carpetas, gente, sorted(set(grupos)), politica


def _carpeta_netexec(linea: str) -> tuple[str, str, str]:
    """Va en columnas de 15 letras, pero un nombre largo empuja a las demás. Los de antes de 2026 no dicen de qué clase es."""
    clase = r"(?:DISKTREE|PRINTQ|DEVICE|IPC|CLUSTER_\w+|UNKNOWN)(?:,TEMPORARY)?"
    m = re.match(rf"(.{{15,}}?) ((?:READ|WRITE|UNKNOWN).*?)? * {clase}(?: +(.*))?$", linea) or re.match(r"(.{15}\S*) ((?:READ|WRITE)\S*)? *(.*)$", linea) or re.match(r"(.+)()()$", linea)
    permiso = {(True, False): "lectura", (True, True): "lectura y escritura", (False, True): "escritura"}.get(("READ" in (m[2] or ""), "WRITE" in (m[2] or "")), "sin acceso")
    return m[1].strip(), permiso, (m[3] or "").strip()


# ---- LDAP -------------------------------------------------------------------

def directorio(s: Servicio) -> None:
    if s.puerto != 389 and "389" in s.ficha["puertos"]:
        return  # los demás enseñan lo mismo
    cifrado = s.puerto in (636, 3269) or s.nombre.lower() in ("ldaps", "ldapssl", "globalcatldapssl")
    with s.abrir(10) as abierta, s.ctx.cliente.cifrar(abierta, "") if cifrado else abierta as c:

        def buscar(**que) -> tuple[list, bytes]:
            """Las entradas y, si hay más, por dónde seguir."""
            c.sendall(ldap.buscar(**que))
            vistas, resto, codigo = [], b"", None
            while codigo is None:
                if not (trozo := c.recv(65_536)):
                    raise ValueError("cortó")
                resto += trozo
                marca = ldap.marca_de(resto)
                nuevas, codigo, resto = ldap.entradas(resto)
                vistas += nuevas
            return vistas, marca

        def todo(base: str, filtro: bytes, atributos: tuple[str, ...] = ()) -> list[tuple[str, dict]]:
            vistas, marca = [], b""
            for _ in range(20 if s.ctx.profundo else 8):
                nuevas, marca = buscar(base=base, ambito=ldap.TODO, filtro=filtro, atributos=atributos, pagina=500, marca=marca)
                vistas += nuevas
                if not marca:
                    break
            return [(donde, {k.lower(): v for k, v in a.items() if v}) for donde, a in vistas]

        raiz = {k.lower(): v for _, a in buscar()[0][:1] for k, v in a.items() if v}
        bases = [b for b in raiz.get("namingcontexts", []) if b and not _SIN_GENTE.match(b)]
        principal = (raiz.get("defaultnamingcontext") or bases or [""])[0]
        nombre, dominio = raiz.get("dnshostname", [""])[0], ldap.dominio(principal)
        hora = raiz.get("currenttime", [""])[0][:14]
        s.equipo(datetime.strptime(hora, "%Y%m%d%H%M%S").replace(tzinfo=UTC) if re.fullmatch(r"\d{14}", hora) else None, nombre=nombre, dominio=dominio)
        for n in (nombre, dominio):
            s.se_llama(n, "LDAP")
        gente, demas = [], []
        for base in bases:
            personas = todo(base, _PERSONAS)
            gente += [a for _, a in personas]
            if personas or base == principal:
                demas += [a for _, a in todo(base, ldap.presente("objectClass"), ("objectClass", "cn", "dNSHostName", "operatingSystem", "description", "info", "comment", "userPassword"))]
    _leer_directorio(s, gente, demas)


def _leer_directorio(s: Servicio, gente: list[dict], demas: list[dict]) -> None:
    cuentas, sin_comprobar, con_servicio = [], [], []
    for a in gente:
        nombre = (a.get("samaccountname") or a.get("uid") or a.get("userprincipalname") or a.get("cn") or [""])[0]
        if not nombre or nombre.endswith("$"):
            continue
        cuentas.append(nombre)
        s.usuario(nombre, a.get("description", [""])[0])
        for atributo, valores in a.items():
            if atributo not in _DE_SITIO | {"description"}:
                for valor in valores[:5]:
                    s.atributo(nombre, atributo, valor[:2_000])
        marcas = a.get("useraccountcontrol", ["0"])[0]
        if marcas.isdigit() and int(marcas) & 0x40_0000:
            sin_comprobar.append(nombre)
        if a.get("serviceprincipalname") and nombre.lower() != "krbtgt":
            con_servicio.append(f"{nombre}: {', '.join(a['serviceprincipalname'][:3])}")
    equipos = []
    for a in demas:
        quien = (a.get("dnshostname") or a.get("cn") or ["una entrada"])[0]
        if "computer" in [c.lower() for c in a.get("objectclass", [])]:
            equipos.append(f"{quien}: {a.get('operatingsystem', ['?'])[0]}")
        if quien not in cuentas and (a.get("samaccountname") or [""])[0] not in cuentas:
            for atributo in ("description", "info", "comment", "userpassword"):
                for valor in a.get(atributo, [])[:3]:
                    s.atributo(quien, atributo, valor)
    s.apuntar("Equipos del dominio", equipos)
    s.apuntar("Cuentas a las que Kerberos no pide comprobación", sin_comprobar)
    s.apuntar("Cuentas de servicio: con cualquier cuenta se puede pedir el resumen de su contraseña (Kerberoast)", con_servicio)
    if cuentas:
        donde = f"ldap{'s' if s.puerto in (636, 3269) else ''}://{s.activo}"
        base = "DC=" + s.ficha.get("equipo", {}).get("dominio", "").replace(".", ",DC=")
        s.hallazgo("ldap-anonimo", f"El directorio enseña {cuenta(len(cuentas), 'usuario', 'usuarios')} a cualquiera", "media",
                   descripcion="Se lee sin cuenta: nombres, descripciones, grupos y a veces contraseñas que alguien dejó escritas.",
                   evidencia=limpiar("Usuarios: " + ", ".join(cuentas), 600), reproducir=para_pegar(["ldapsearch", "-x", "-H", donde, "-b", base, "(objectClass=person)"]),
                   remedio="No permitas consultas sin identificarse.")


# ---- escritorio remoto, WinRM y RPC -----------------------------------------

def rdp(s: Servicio) -> None:
    def pedir(c, protocolos: int) -> int | None:
        """Qué forma de entrar elige de las que se le ofrecen. None si no le vale ninguna."""
        c.sendall(b"\x03\0\0\x13\x0e\xe0\0\0\0\0\0\x01\0\x08\0" + struct.pack("<I", protocolos))
        datos = recibir(c, struct.unpack(">H", recibir(c, 4)[2:])[0] - 4)
        if datos[1] & 0xF0 != 0xD0:
            raise ValueError("no es un escritorio remoto")
        return 0 if len(datos) < 15 else struct.unpack_from("<I", datos, 11)[0] if datos[7] == 2 else None

    with contextlib.suppress(*_PIFIAS), s.abrir() as c:
        if (pedir(c, 3) or 0) & 2:
            with s.ctx.cliente.cifrar(c, "") as cifrada:
                from .servicios import nombres_de
                nombres_de(s, cifrada)
                ficha = ber.secuencia(ber.tlv(0xA0, ber.entero(2)), ber.tlv(0xA1, ber.secuencia(ber.secuencia(ber.tlv(0xA0, ber.octetos(ntlm.PREGUNTA))))))
                cifrada.sendall(ficha)
                _se_presenta(s, ntlm.leer_reto(cifrada.recv(8_192)), "escritorio remoto")
    with s.abrir() as c:
        if pedir(c, 1) is not None:
            s.hallazgo("rdp-sin-nla", "El escritorio remoto enseña su pantalla antes de pedir la cuenta", "baja",
                       descripcion="Sin comprobar antes la cuenta (NLA), cualquiera llega a la pantalla de entrada: se ven nombres de usuario y hay más código al alcance de un fallo.",
                       evidencia="Acepta entrar solo con TLS", reproducir=f"nmap -Pn -p {s.puerto} --script rdp-enum-encryption {s.host}", remedio="Exige la autenticación a nivel de red (NLA).")


def winrm(s: Servicio) -> None:
    esquema = "https" if s.puerto == 5986 or s.nombre == "https" else "http"
    r = s.ctx.cliente.pedir(f"{direccion_base(esquema, s.host, s.puerto)}/wsman", metodo="POST", cuerpo=b"", cabeceras={
        "Authorization": f"Negotiate {base64.b64encode(ntlm.PREGUNTA).decode()}", "Content-Type": "application/soap+xml;charset=UTF-8"})
    for valor in r.todas("www-authenticate"):
        if m := re.match(r"(?:Negotiate|NTLM) ([A-Za-z0-9+/=]+)", valor):
            _se_presenta(s, ntlm.leer_reto(base64.b64decode(m[1])), "WinRM")


def direcciones(s: Servicio) -> None:
    def leer(c) -> bytes:
        cabecera = recibir(c, 16)
        return cabecera + recibir(c, dcerpc.largo(cabecera) - 16)

    with s.abrir() as c:
        c.sendall(dcerpc.SALUDO)
        if not dcerpc.aceptado(leer(c)):
            return
        c.sendall(dcerpc.PREGUNTA)
        s.apuntar("Nombres y direcciones de todas sus redes", [d for d in dcerpc.direcciones(leer(c)) if d != s.ip])


# ---- Kerberos ---------------------------------------------------------------

def kerberos(ctx: Contexto, abiertos: list[Servicio], mirar: Callable) -> None:
    """Al final, cuando ya se sabe cómo se llama el dominio y quién hay en él."""
    for s in abiertos:
        if s.puerto == 88 or s.nombre.lower() in ("kerberos-sec", "kerberos"):
            mirar(s, _quien_existe)


def _dominios(s: Servicio) -> list[str]:
    """Cómo se llama su dominio, o cómo se puede llamar si no lo ha dicho."""
    dicho = [s.ficha.get("equipo", {}).get("dominio", ""), *(d.get("dominio", "") for d in s.ficha.get("udp", {}).values())]
    if sabido := next((d for d in dicho if "." in d), ""):
        return [sabido]
    nombres = [n for n in (s.host, *s.ficha["nombres"]) if not es_ip(n)]
    return [z for z in dict.fromkeys(z for n in nombres for z in (dominio_registrable(n), n.partition(".")[2])) if z and "." in z][:4]


def _quien_existe(s: Servicio) -> None:
    def preguntar(usuario: str) -> krb.Respuesta | None:
        with contextlib.suppress(*_PIFIAS), s.abrir() as c:
            mensaje = krb.pedir_entrada(usuario, reino)
            c.sendall(struct.pack(">I", len(mensaje)) + mensaje)
            return krb.leer_respuesta(recibir_marco(c), usuario)
        return None

    for dominio in _dominios(s):
        reino = dominio.upper()
        nadie = preguntar("ojo-no-existe-7f3a")
        if nadie and nadie.codigo != krb.OTRO_REINO:
            break
    else:
        s.ctx.nota(f"{s.host} tiene Kerberos, pero no se sabe cómo se llama su dominio: no se le ha podido preguntar por usuarios.")
        return
    s.equipo(nadie.hora, dominio=dominio)
    conocidos = [u for u in s.ficha.get("usuarios", {}) if not u.endswith("$")]
    probar = conocidos if nadie.codigo != krb.NO_EXISTE else [*conocidos, *CORRIENTES]
    if s.ctx.profundo and s.ctx.opciones.externas and nadie.codigo == krb.NO_EXISTE and NOMBRES.is_file():
        probar += NOMBRES.read_text(encoding="utf-8", errors="replace").split()
    probar = list({u.lower(): u for u in reversed(probar)}.values())[::-1]
    resumenes = {}
    for usuario, r in s.ctx.paralelo(preguntar, probar, 20, "usuarios de Kerberos"):
        if r is None or r.codigo not in (0, krb.FALTA_PROBAR, krb.BLOQUEADO, krb.CADUCADA):
            continue
        s.usuario(usuario, {krb.BLOQUEADO: "Desactivada o bloqueada", krb.CADUCADA: "Contraseña caducada"}.get(r.codigo, ""))
        if r.resumen:
            resumenes[usuario] = r.resumen
            guardar_secreto(s.ctx, "resumen de contraseña (AS-REP)", s.activo, r.resumen, usuario)
    if resumenes:
        quienes = sorted(resumenes)
        s.hallazgo("kerberos-sin-comprobar", f"Kerberos entrega el resumen de la contraseña de {limpiar(enumera(quienes[:6]), 120)}", "alta",
                   descripcion="Esas cuentas tienen quitada la comprobación previa. Con el resumen se prueban contraseñas en casa, sin volver a conectarse, hasta dar con la suya (AS-REP roasting).",
                   evidencia="\n".join(f"{limpiar(resumenes[u], 70)}" for u in quienes[:6]) + "\nCompletos en secretos.jsonl",
                   reproducir=para_pegar(["GetNPUsers.py", f"{reino}/{quienes[0]}", "-no-pass", "-dc-ip", s.ip, "-format", "john", "-outputfile", "resumen.txt"], ["john", "--wordlist=/usr/share/wordlists/rockyou.txt", "resumen.txt"]),
                   remedio="Quita «No pedir la autenticación Kerberos previa» de esas cuentas y cámbiales la contraseña.")
