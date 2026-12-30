"""Puertos abiertos, TCP y UDP, y servicios que no deberían contestar a cualquiera."""

from __future__ import annotations

import ipaddress
import re
import textwrap
import xml.etree.ElementTree as ET
from functools import cache
from pathlib import Path

from .. import externas
from ..barrido import Resultado
from ..modelo import Hallazgo, cuenta, enumera, limpiar
from ..motor import Contexto, Opciones
from ..red import NADIE, ErrorPeticion
from . import udp

HILOS_TCP = 120
TOTAL = 65_535
POCOS_EQUIPOS = 8  # en profundo se miran todos los puertos si no hay más: a un ritmo prudente son unos minutos por equipo
WEB = (80, 81, 443, 591, 2082, 2083, 2086, 2087, 2095, 2096, 3000, 3001, 4000, 4443, 5000, 5001, 5601, 7001, 7443, 7474, 8000, 8001, 8008, 8010,
       8080, 8081, 8082, 8083, 8086, 8088, 8089, 8090, 8091, 8161, 8180, 8443, 8500, 8834, 8880, 8888, 8983, 9000, 9001, 9080, 9090, 9091, 9200,
       9443, 9999, 10000, 10250, 10255, 10443, 15672, 16686, 18080, 50000)
SERVICIOS = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 88: "kerberos", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios",
             143: "imap", 389: "ldap", 445: "smb", 464: "kpasswd", 465: "smtps", 512: "rexec", 513: "rlogin", 514: "rsh", 587: "smtp", 593: "msrpc-http",
             636: "ldaps", 873: "rsync", 993: "imaps", 995: "pop3s", 1080: "socks", 1099: "rmi", 1433: "mssql", 1521: "oracle", 1723: "pptp", 1883: "mqtt",
             2049: "nfs", 2181: "zookeeper", 2375: "docker", 2379: "etcd", 3128: "proxy", 3268: "ldap", 3269: "ldaps", 3306: "mysql", 3389: "rdp",
             4369: "epmd", 5432: "postgresql", 5672: "amqp", 5900: "vnc", 5984: "couchdb", 5985: "winrm", 5986: "winrm", 6379: "redis", 6443: "kubernetes",
             8009: "ajp", 9042: "cassandra", 9092: "kafka", 9200: "elasticsearch", 9389: "adws", 11211: "memcached", 27017: "mongodb", 47001: "winrm"}
# Los de servicios menos corrientes para los que hay plantillas de nuclei. Faltan a propósito 9100, que en una impresora imprime lo que
# se le mande, y los de máquinas industriales (102, 502, 44818…), que no siempre aguantan una pregunta.
OTROS = (7, 13, 70, 79, 179, 264, 523, 541, 548, 554, 1001, 1025, 1234, 1235, 1604, 1666, 1801, 1911, 2002, 2525, 2809, 3200, 3299, 3310, 3632, 4190,
         4244, 4712, 4786, 4899, 4911, 5005, 5222, 5236, 5555, 6000, 6200, 6380, 6556, 6667, 6835, 7002, 7676, 7777, 7900, 8013, 8087, 8291, 8649,
         8728, 8825, 8889, 9034, 10001, 10134, 10911, 11300, 20880, 25565, 30005, 50001, 60129, 61613, 61616)
# Servicios que casi nunca deben estar abiertos a internet.
SENSIBLES = {"telnet", "rpcbind", "msrpc", "netbios", "ldap", "smb", "rexec", "rlogin", "rsh", "rsync", "rmi", "mssql", "oracle", "nfs", "zookeeper",
             "docker", "etcd", "mysql", "rdp", "epmd", "postgresql", "vnc", "couchdb", "winrm", "redis", "ajp", "cassandra", "kafka", "elasticsearch",
             "memcached", "mongodb"}
SONDEO = (443, 80, 22, 8080, 8443, 21, 25, 3389)
# Adonde se llega sin pasar por el router.
LOCALES = [ipaddress.ip_network(r) for r in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
                                             "::1/128", "fc00::/7", "fe80::/10")]
# Guiones de nmap que solo preguntan: ninguno prueba contraseñas, tumba servicios ni explota nada.
GUIONES = """afp-serverinfo afp-showmount ajp-auth ajp-methods amqp-info cassandra-info couchdb-databases couchdb-stats cups-info cups-queue-info db2-das-info
    dict-info docker-version drda-info epmd-info finger flume-master-info ftp-anon ftp-syst ganglia-info giop-info gopher-ls gpsd-info hadoop-datanode-info
    hadoop-jobtracker-info hadoop-namenode-info hadoop-secondary-namenode-info hadoop-tasktracker-info hbase-master-info hbase-region-info hddtemp-info
    imap-capabilities imap-ntlm-info irc-info iscsi-info isns-info jdwp-version ldap-rootdse maxdb-info memcached-info mongodb-databases mongodb-info
    mqtt-subscribe ms-sql-info ms-sql-ntlm-info msrpc-enum mysql-info ncp-serverinfo ndmp-fs-info nfs-ls nfs-showmount nfs-statfs nntp-ntlm-info
    oracle-tns-version pop3-capabilities pop3-ntlm-info rdp-enum-encryption rdp-ntlm-info redis-info riak-http-info rmi-dumpregistry rpcinfo
    rsync-list-modules rtsp-methods rusers smb-mbenum smb-os-discovery smb-protocols smb-security-mode smb-vuln-ms17-010 smb2-capabilities
    smb2-security-mode smb2-time smtp-commands smtp-ntlm-info socks-auth-info ssh-hostkey sshv1 ssl-ccs-injection ssl-dh-params ssl-heartbleed ssl-poodle
    telnet-encryption telnet-ntlm-info upnp-info uptime-agent-info versant-info vmware-version vnc-info voldemort-info weblogic-t3-info x11-access
    xmlrpc-methods xmpp-info""".split()
FALLOS_DE_NMAP = {  # guion → lo que significa que diga «VULNERABLE»
    "smb-vuln-ms17-010": ("EternalBlue (MS17-010): se entra en el Windows sin contraseña", "critica", "CVE-2017-0143", "Instala los parches de Microsoft de marzo de 2017 y desactiva SMB 1."),
    "ssl-heartbleed": ("Heartbleed: se puede leer la memoria del servidor", "critica", "CVE-2014-0160", "Actualiza OpenSSL y cambia las claves y contraseñas que hayan pasado por ahí."),
    "ssl-ccs-injection": ("OpenSSL deja descifrar la conexión a quien esté en medio (CCS Injection)", "media", "CVE-2014-0224", "Actualiza OpenSSL."),
    "ssl-poodle": ("Acepta SSL 3, que se puede descifrar (POODLE)", "baja", "CVE-2014-3566", "Desactiva SSL 3."),
    "ssl-dh-params": ("Cifra con claves Diffie-Hellman débiles (Logjam)", "baja", "CVE-2015-4000", "Usa grupos de 2048 bits o más, o solo curvas elípticas."),
}
POCOS_PUERTOS = 60  # con más, nmap solo hace las preguntas más corrientes: si no, no acaba
_CPE = re.compile(r"cpe:/a:([a-z0-9_.!~%-]+:[a-z0-9_.!~%-]+)", re.I)  # el nombre oficial de un programa: «fabricante:producto»


def ejecutar(ctx: Contexto) -> str:
    objetivos = equipos(ctx)
    ajenas = [ip for ip, d in ctx.estado.ips.items() if d["proveedor"] and ip not in objetivos]
    if ajenas:
        ctx.nota(f"No se escanean los puertos de {cuenta(len(ajenas), 'IP', 'IPs')} de una CDN o de un proveedor: no son del objetivo.")
    objetivos = _descartar_mudas(ctx, objetivos)

    tareas = [(ip, puerto, host) for ip, hosts in objetivos.items() for puerto in _puertos(ctx, hosts)
              if (host := next((h for h in hosts if ctx.alcance.permite(h, puerto)), None))]
    probados: dict[str, int] = {}
    abiertos: dict[str, dict[int, str]] = {}
    rechazan: set[str] = set()
    for (ip, puerto, _), (contesta, saludo) in ctx.paralelo(lambda t: _probar(ctx, *t), tareas, HILOS_TCP, "puertos"):
        probados[ip] = probados.get(ip, 0) + 1
        if saludo is not None:
            abiertos.setdefault(ip, {})[puerto] = saludo
        elif contesta:
            rechazan.add(ip)
    if todos_los_puertos(ctx.opciones, len(objetivos)):
        _barrer(ctx, objetivos, probados, abiertos, rechazan)
    abiertos = _sin_fingidos(ctx, abiertos)
    udp.mirar(ctx, objetivos)
    rechazan |= {ip for ip in objetivos if ctx.estado.ips[ip].get("udp")}
    _avisar_de_calladas(ctx, {ip: n for ip, n in probados.items() if ip not in abiertos and ip not in rechazan})
    for ip, puertos in abiertos.items():
        if _dice_que_si_a_todo(puertos, probados[ip]):
            ctx.nota(f"{ip} dice tener casi todos los puertos abiertos: es un cortafuegos contestando por ellos. Solo se miran 80 y 443.")
            puertos = {p: s for p, s in puertos.items() if p in (80, 443)}
        datos = ctx.estado.ips[ip]
        datos["puertos"] = {str(p): {"servicio": SERVICIOS.get(p, ""), "producto": "", "version": "", "saludo": limpiar(s, 120)} for p, s in sorted(puertos.items())}
        datos["escaneada"] = True
    _identificar_con_nmap(ctx, {ip: objetivos[ip] for ip in abiertos})
    _revisar_servicios(ctx, objetivos)
    total = sum(len(d["puertos"]) + len(d.get("udp", {})) for d in ctx.estado.ips.values())
    return f"{cuenta(total, 'puerto abierto', 'puertos abiertos')} en {len(abiertos)} de {cuenta(len(objetivos), 'IP', 'IPs')}"


def _dice_que_si_a_todo(abiertos: dict[int, str], probados: int) -> bool:
    return len(abiertos) > 25 and len(abiertos) > probados * 0.6


def todos_los_puertos(opciones: Opciones, equipos: int) -> bool:
    return opciones.puertos == "todos" or opciones.modo == "profundo" and equipos <= POCOS_EQUIPOS


def _barrer(ctx: Contexto, objetivos: dict[str, list[str]], probados: dict[str, int], abiertos: dict[str, dict[int, str]], rechazan: set[str]) -> None:
    """Los 65 535 puertos de cada equipo, menos los que ya se han mirado."""
    por_barrer = [ip for ip in objetivos if ip in probados and not _dice_que_si_a_todo(abiertos.get(ip, {}), probados[ip])]
    hechos: dict[str, int] = {}

    def barrer(ip: str) -> Resultado:
        vistos = set(_puertos(ctx, objetivos[ip]))

        def avanzar(n: int) -> None:
            hechos[ip] = n
            ctx.consola.avance("todos los puertos", sum(hechos.values()), len(por_barrer) * (TOTAL - len(vistos)))
        return ctx.cliente.barrer(objetivos[ip], ip, (p for p in range(1, TOTAL + 1) if p not in vistos), avanzar)
    nuevos = []
    for ip, r in ctx.paralelo(barrer, por_barrer, 4):
        if r.fingidos:
            ctx.nota(f"{ip} dice que sí a casi cualquier puerto: es un cortafuegos contestando por ellos. Solo se miraron los habituales.")
            continue
        probados[ip] += r.probados
        if r.cerrados:
            rechazan.add(ip)
        nuevos += [(ip, p, next(h for h in objetivos[ip] if ctx.alcance.permite(h, p))) for p in r.abiertos]
    for (ip, puerto, _), (_, saludo) in ctx.paralelo(lambda t: _probar(ctx, *t), nuevos, HILOS_TCP, "puertos encontrados"):
        abiertos.setdefault(ip, {})[puerto] = saludo or ""


def equipos(ctx: Contexto) -> dict[str, list[str]]:
    """IP → nombres (o la propia IP) por los que está permitido tocarla."""
    objetivos: dict[str, list[str]] = {}
    for ip, datos in ctx.estado.ips.items():
        if not datos["proveedor"] and ctx.alcance.permite_ip(ip):
            objetivos[ip] = [n for n in datos["nombres"] if ctx.alcance.permite(n)]
    for red in ctx.alcance.redes():
        for direccion in red:
            ip = str(direccion)
            if ctx.alcance.permite(ip):
                objetivos.setdefault(ip, []).append(ip)
                ctx.estado.ips.setdefault(ip, {"nombres": [], "asn": "", "organizacion": "", "proveedor": "", "cdn": False, "puertos": {}})
    return {ip: hosts for ip, hosts in objetivos.items() if hosts}


def _puertos(ctx: Contexto, hosts: list[str]) -> list[int]:
    puertos = {*WEB, *SERVICIOS, *OTROS, *(p for h in hosts for p in ctx.alcance.puertos_declarados(h))}
    if ctx.profundo:
        puertos |= _mil_mas_comunes()
    return sorted(puertos)


def _mil_mas_comunes() -> set[int]:
    try:
        lineas = Path("/usr/share/nmap/nmap-services").read_text(errors="replace").splitlines()
    except OSError:
        return set(range(1, 1025))
    tcp = [(float(c[2]), int(c[1].split("/")[0])) for c in (l.split() for l in lineas if not l.startswith("#")) if len(c) > 2 and c[1].endswith("/tcp")]
    return {puerto for _, puerto in sorted(tcp, reverse=True)[:1000]}


def _descartar_mudas(ctx: Contexto, objetivos: dict[str, list[str]]) -> dict[str, list[str]]:
    """En rangos grandes, comprueba primero qué IPs contestan en algún puerto habitual."""
    sin_nombre = [ip for ip, hosts in objetivos.items() if hosts == [ip]]
    if len(sin_nombre) < 16 or ctx.profundo:
        return objetivos
    tareas = [(ip, p, ip) for ip in sin_nombre for p in SONDEO if ctx.alcance.permite(ip, p)]
    tareas += [(nadie, p, nadie) for nadie in {_control(ip) for ip in sin_nombre} if nadie for p in SONDEO]
    contestan = {(ip, p) for (ip, p, _), r in ctx.paralelo(lambda t: _responde(ctx, *t), tareas, HILOS_TCP, "buscando equipos") if r}
    mudas = set()
    for ip in sin_nombre:
        utiles = [p for p in SONDEO if ctx.alcance.permite(ip, p) and (_control(ip), p) not in contestan]
        if utiles and not any((ip, p) in contestan for p in utiles):
            mudas.add(ip)
    if mudas:
        ctx.nota(f"Sin respuesta de {cuenta(len(mudas), 'IP', 'IPs')} del rango en {len(SONDEO)} puertos habituales: no se miró más ahí. Usa --profundo para insistir.")
    return {ip: hosts for ip, hosts in objetivos.items() if ip not in mudas}


def es_local(ip: str) -> bool:
    return any(ipaddress.ip_address(ip) in red for red in LOCALES)


def _control(ip: str) -> str:
    """Dirección de nadie con la que comparar lo que contesta `ip`. Vacía si `ip` está en la red local."""
    return "" if es_local(ip) else NADIE[ipaddress.ip_address(ip).version]


def _sin_fingidos(ctx: Contexto, abiertos: dict[str, dict[int, str]]) -> dict[str, dict[int, str]]:
    """Quita los puertos que no abre el objetivo sino la propia red: el router, la VPN o un proxy."""
    dudas = {(nadie, p) for ip, puertos in abiertos.items() if (nadie := _control(ip)) for p in puertos}
    de_la_red: dict[str, dict[int, str]] = {}
    for (nadie, puerto), (_, saludo) in ctx.paralelo(lambda d: _probar(ctx, d[0], d[1], d[0]), sorted(dudas), HILOS_TCP, "puertos fingidos"):
        if saludo is not None:
            de_la_red.setdefault(nadie, {})[puerto] = saludo
    if fingidos := sorted({p for puertos in de_la_red.values() for p in puertos}):
        lista = ", ".join(map(str, fingidos[:10])) + (f" y {len(fingidos) - 10} más" if len(fingidos) > 10 else "")
        salvo = ", salvo 80 y 443: ahí decide la visita a la web" if {80, 443} & {*fingidos} else ""
        ctx.nota(f"Tu propia red (router, VPN o proxy) abre estos puertos en cualquier IP, aunque no sea de nadie: {lista}. "
                 f"Solo se apuntan donde un servicio saludó{salvo}.")
    creibles = {ip: _creibles(puertos, de_la_red.get(_control(ip), {})) for ip, puertos in abiertos.items()}
    return {ip: puertos for ip, puertos in creibles.items() if puertos}


def _creibles(puertos: dict[int, str], de_la_red: dict[int, str]) -> dict[int, str]:
    """Los que abre la red valen si hubo un saludo propio. 80 y 443 se quedan: la fase web comprueba si hay alguien."""
    return {p: s for p, s in puertos.items() if p not in de_la_red or p in (80, 443) or (s and s != de_la_red[p])}


def _avisar_de_calladas(ctx: Contexto, calladas: dict[str, int]) -> None:
    """Una máquina apagada o una VPN caída no pueden pasar por un objetivo sin fallos."""
    if calladas:
        lista = [*list(calladas)[:5], *([f"{len(calladas) - 5} más"] if len(calladas) > 5 else [])]
        ctx.nota(f"{enumera(lista)} {'no contesta' if len(calladas) == 1 else 'no contestan'} en ninguno de los {max(calladas.values())} puertos probados, ni para rechazar. "
                 "Puede ser una máquina apagada, un cortafuegos que calla o que no llegues a ella: si vas por una VPN, mira que siga conectada.")


def _rechaza(e: ErrorPeticion) -> bool:
    """Un rechazo también demuestra que hay alguien."""
    return getattr(e, "motivo", "") == "rechazada"


def _responde(ctx: Contexto, ip: str, puerto: int, host: str) -> bool:
    try:
        ctx.cliente.tcp(host, puerto, ip).close()
        return True
    except ErrorPeticion as e:
        return _rechaza(e)


def _probar(ctx: Contexto, ip: str, puerto: int, host: str) -> tuple[bool, str | None]:
    """Si contesta alguien y, con el puerto abierto, el saludo del servicio: vacío si no dice nada."""
    try:
        conexion = ctx.cliente.tcp(host, puerto, ip)
    except ErrorPeticion as e:
        return _rechaza(e), None
    with conexion:
        if puerto in WEB:
            return True, ""
        try:
            conexion.settimeout(1)
            return True, conexion.recv(256).decode("latin-1")
        except OSError:
            return True, ""


# ---- identificación --------------------------------------------------------

def _identificar_con_nmap(ctx: Contexto, objetivos: dict[str, list[str]]) -> None:
    if not objetivos:
        return
    if not ctx.opciones.externas or not externas.instalada("nmap"):
        ctx.nota("Sin nmap: los servicios se identifican solo por su puerto y su saludo.")
        return
    for ip, xml in ctx.paralelo(lambda ip: _nmap(ctx, ip, objetivos[ip]), list(objetivos), 4, "identificando servicios"):
        for puerto, datos in leer_nmap(xml).items():
            if puerto not in ctx.estado.ips[ip]["puertos"]:
                continue
            ctx.estado.ips[ip]["puertos"][puerto].update({k: v for k, v in datos.items() if v})
            host = next((h for h in objetivos[ip] if ctx.alcance.permite(h, int(puerto))), ip)
            for guion, dicho in datos.get("detalles", {}).items():
                if fallo := fallo_de_nmap(guion, dicho, host, int(puerto)):
                    ctx.hallazgo(fallo)


@cache
def guiones() -> tuple[str, ...]:
    """Los que trae este nmap."""
    try:
        hay = set(re.findall(r'filename = "([^"]+)\.nse"', Path("/usr/share/nmap/scripts/script.db").read_text(encoding="utf-8", errors="replace")))
    except OSError:
        return ()
    return tuple(g for g in GUIONES if g in hay)


def _nmap(ctx: Contexto, ip: str, hosts: list[str]) -> str:
    # Para saber qué servicio es pide «/», y puede que solo se autorice otra ruta.
    puertos = [p for p in ctx.estado.ips[ip]["puertos"] if any(ctx.alcance.permite(h, int(p), "/") for h in hosts)]
    if not puertos:
        return ""
    comun = ["nmap", *(["-6"] if ":" in ip else []), "-sT", "-Pn", "-n", "-sV", "-p", ",".join(puertos), "-oX", "-"]
    xml = ""
    if len(puertos) <= POCOS_PUERTOS:
        preguntas = ["--script", ",".join(guiones()), "--script-timeout", "40s"] if guiones() else []
        xml = ctx.externa([*comun, *preguntas, "--host-timeout", "300s", ip], 330).texto
    # Si se le acaba el tiempo no cuenta nada de nada: se vuelve a preguntar, pero lo justo.
    return xml if leer_nmap(xml) else ctx.externa([*comun, "--version-light", "--host-timeout", "120s", ip], 150).texto


def leer_nmap(xml: str) -> dict[str, dict]:
    try:
        raiz = ET.fromstring(xml)
    except ET.ParseError:
        return {}
    puertos = {}
    for nodo in raiz.iter("port"):
        servicio, estado = nodo.find("service"), nodo.find("state")
        if servicio is not None and estado is not None and estado.get("state") == "open":
            nombre = servicio.get("name", "")
            if servicio.get("tunnel") == "ssl" and nombre == "http":
                nombre = "https"
            fichas = [m[1] for c in servicio.iter("cpe") if (m := _CPE.match(c.text or ""))]
            puertos[nodo.get("portid", "")] = {"servicio": limpiar(nombre, 40), "producto": limpiar(servicio.get("product", ""), 80),
                                              "version": limpiar(servicio.get("version", ""), 40), "cpe": fichas[0] if fichas else ""}
            _apuntar_guiones(puertos[nodo.get("portid", "")], nodo)
    del_equipo = next((puertos[p] for p in ("445", "139", *puertos) if p in puertos), None)
    if del_equipo is not None:
        for nodo in raiz.iter("hostscript"):
            _apuntar_guiones(del_equipo, nodo)
    return puertos


def _apuntar_guiones(ficha: dict, nodo: ET.Element) -> None:
    for guion in nodo.findall("script"):
        lineas = textwrap.dedent(guion.get("output", "").strip("\r\n")).splitlines()
        dicho = "\n".join(l[:len(l) - len(l.lstrip())].replace("\t", "  ") + limpiar(l, 300) for l in lineas[:80] if l.strip())
        if dicho and guion.get("id"):
            ficha.setdefault("detalles", {})[limpiar(guion.get("id"), 60)] = dicho


def fallo_de_nmap(guion: str, dicho: str, host: str, puerto: int) -> Hallazgo | None:
    if guion not in FALLOS_DE_NMAP or not re.search(r"State: (?:LIKELY )?VULNERABLE", dicho):
        return None
    titulo, severidad, cve, remedio = FALLOS_DE_NMAP[guion]
    return Hallazgo("fallo-de-nmap", titulo, severidad, "probable" if "LIKELY" in dicho else "confirmada", f"{host}:{puerto}", parametro=guion,
                    descripcion="Lo ha comprobado nmap preguntando, sin aprovechar el fallo.", evidencia=limpiar(dicho, 600),
                    reproducir=f"nmap -Pn -sV -p {puerto} --script {guion} {host}", remedio=remedio, referencias=[f"https://nvd.nist.gov/vuln/detail/{cve}"])


# ---- servicios abiertos ----------------------------------------------------

_DIALOGOS = {
    # servicio: [(lo que se envía, lo que delata que atiende sin autenticar)]
    "redis": [(b"PING\r\n", b"+PONG")],
    "memcached": [(b"version\r\n", b"VERSION ")],
    "zookeeper": [(b"ruok", b"imok")],
    "ftp": [(b"USER anonymous\r\n", b"331"), (b"PASS anonymous@\r\n", b"230")],
}


def _revisar_servicios(ctx: Contexto, objetivos: dict[str, list[str]]) -> None:
    tareas = []
    for ip, hosts in objetivos.items():
        for puerto, datos in ctx.estado.ips[ip]["puertos"].items():
            servicio = datos["servicio"]
            host = next((h for h in hosts if ctx.alcance.permite(h, int(puerto))), "")
            if servicio in SENSIBLES and host:
                donde = "a la vista en la red" if es_local(ip) else "accesible desde internet"
                ctx.hallazgo(Hallazgo(
                    "servicio-expuesto", f"Servicio sensible {donde}: {servicio}", "baja", "confirmada", f"{host}:{puerto}",
                    descripcion="Este servicio suele reservarse a los equipos que lo necesitan. Que conteste no implica un fallo por sí solo.",
                    evidencia=" ".join(x for x in (f"{ip}:{puerto} abierto", datos["producto"], datos["version"], datos["saludo"]) if x),
                    reproducir=f"nmap -Pn -sV -p {puerto} {host}", remedio="Restringe el acceso por cortafuegos o VPN."))
            if servicio in _DIALOGOS and host:
                tareas.append((host, int(puerto), servicio))
    for _ in ctx.paralelo(lambda t: probar_servicio(ctx, *t), tareas):
        pass


def probar_servicio(ctx: Contexto, host: str, puerto: int, servicio: str) -> None:
    """Pregunta algo inofensivo y mira si contesta sin pedir credenciales."""
    transcripcion = []
    try:
        with ctx.cliente.tcp(host, puerto, tiempo=4) as conexion:
            conexion.settimeout(4)
            if servicio == "ftp":
                conexion.recv(1000)
            for envio, esperado in _DIALOGOS[servicio]:
                conexion.sendall(envio)
                respuesta = conexion.recv(1000)
                transcripcion.append(f"> {envio.decode().strip()} < {limpiar(respuesta.decode('latin-1'), 80)}")
                if not respuesta.startswith(esperado):
                    return
    except (ErrorPeticion, OSError):
        return
    ctx.hallazgo(Hallazgo(
        "servicio-sin-autenticar", f"{servicio} atiende sin autenticación", "media" if servicio == "ftp" else "alta", "confirmada", f"{host}:{puerto}",
        descripcion="El servicio acepta órdenes de cualquiera. Solo se le ha hecho una pregunta inofensiva; no se han leído datos.",
        evidencia=" | ".join(transcripcion), reproducir=f"nc -v {host} {puerto}",
        remedio="Exige autenticación y limita el acceso por red."))
