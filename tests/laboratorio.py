"""Servidores DNS y HTTP locales para las pruebas. Nada de esto sale de la máquina."""

import contextlib
import http.server
import ipaddress
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

CODIGOS = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257, "AXFR": 252}
TIPOS = {v: k for k, v in CODIGOS.items()}


def _nombre(n):
    return b"".join(bytes([len(e)]) + e.encode() for e in n.rstrip(".").split(".") if e) + b"\0"


def _rdata(tipo, valor):
    if tipo in ("A", "AAAA"):
        return ipaddress.ip_address(valor).packed
    if tipo in ("CNAME", "NS", "PTR"):
        return _nombre(valor)
    if tipo == "MX":
        prioridad, destino = valor.split()
        return struct.pack(">H", int(prioridad)) + _nombre(destino)
    if tipo == "TXT":
        return bytes([len(valor)]) + valor.encode()
    if tipo == "SOA":
        a, b, *nums = valor.split()
        return _nombre(a) + _nombre(b) + struct.pack(">5I", *map(int, nums))
    raise ValueError(tipo)


def _un_puerto_para_los_dos():
    """Un puerto libre a la vez en TCP y en UDP: que lo esté en uno no dice nada del otro."""
    for _ in range(50):
        tcp, udp = socket.create_server(("127.0.0.1", 0)), socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            udp.bind(tcp.getsockname())
            return tcp, udp
        except OSError:
            tcp.close()
            udp.close()
    raise OSError("no hay ningún puerto libre en TCP y en UDP a la vez")


class ServidorDNS:
    """Zona mínima por UDP y TCP. `registros` es una lista de (nombre, tipo, valor)."""

    def __init__(self, registros, axfr=False, truncar=False, mudo=False, id_falso=False):
        self.registros, self.axfr = registros, axfr
        self.truncar, self.mudo, self.id_falso = truncar, mudo, id_falso
        self.consultas = []
        self.tcp, self.udp = _un_puerto_para_los_dos()
        self.puerto = self.tcp.getsockname()[1]
        self.direccion = f"127.0.0.1:{self.puerto}"
        for bucle in (self._bucle_udp, self._bucle_tcp):
            threading.Thread(target=bucle, daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.cerrar()

    def cerrar(self):
        self.udp.close()
        self.tcp.close()

    def _buscar(self, nombre, tipo):
        directos = [r for r in self.registros if r[0] == nombre]
        if not directos:
            for n, t, v in self.registros:
                if n.startswith("*.") and nombre.endswith(n[1:]):
                    directos.append((nombre, t, v))
        existe = bool(directos) or any(r[0].endswith("." + nombre) for r in self.registros)
        alias = [r for r in directos if r[1] == "CNAME"]
        if alias and tipo != "CNAME":
            rcode, resto = self._buscar(alias[0][2], tipo)
            return rcode, alias + resto
        return (0 if existe else 3), [r for r in directos if r[1] == tipo]

    @staticmethod
    def _registro(nombre, tipo, valor):
        datos = _rdata(tipo, valor)
        return _nombre(nombre) + struct.pack(">HHIH", CODIGOS[tipo], 1, 60, len(datos)) + datos

    def _responder(self, paquete, tcp):
        ident = struct.unpack(">H", paquete[:2])[0]
        i, etiquetas = 12, []
        while paquete[i]:
            etiquetas.append(paquete[i + 1:i + 1 + paquete[i]].decode().lower())
            i += paquete[i] + 1
        pregunta = paquete[12:i + 5]
        tipo = TIPOS.get(struct.unpack(">H", paquete[i + 1:i + 3])[0], "?")
        nombre = ".".join(etiquetas)
        self.consultas.append((nombre, tipo))
        if tipo == "AXFR":
            soa = [r for r in self.registros if r[0] == nombre and r[1] == "SOA"]
            zona = soa + [r for r in self.registros if r[1] != "SOA"] + soa if self.axfr and tcp else []
            rcode, respuestas = (0, zona) if zona else (5, [])
        else:
            rcode, respuestas = self._buscar(nombre, tipo)
        marcas = 0x8180 | rcode
        if self.truncar and not tcp:
            marcas, respuestas = marcas | 0x0200, []
        if self.id_falso:
            ident ^= 0xFFFF
        cabecera = struct.pack(">HHHHHH", ident, marcas, 1, len(respuestas), 0, 0)
        return cabecera + pregunta + b"".join(self._registro(*r) for r in respuestas)

    def _bucle_udp(self):
        while True:
            try:
                paquete, origen = self.udp.recvfrom(4096)
                if self.mudo:
                    self.consultas.append(None)
                    continue
                self.udp.sendto(self._responder(paquete, tcp=False), origen)
            except OSError:
                return

    def _bucle_tcp(self):
        while True:
            try:
                conexion, _ = self.tcp.accept()
            except OSError:
                return
            with conexion, contextlib.suppress(OSError, struct.error):  # quien mira qué puertos hay abiertos no pregunta nada
                largo = struct.unpack(">H", conexion.recv(2))[0]
                respuesta = self._responder(conexion.recv(largo), tcp=True)
                conexion.sendall(struct.pack(">H", len(respuesta)) + respuesta)


class ServidorTCP:
    """`atender(conexion)` conversa con quien llame. Sirve para los protocolos que no son HTTP."""

    def __init__(self, atender, tls=None):
        self.escucha = socket.create_server(("127.0.0.1", 0))
        self.puerto = self.escucha.getsockname()[1]
        self.visitas = 0

        def conversar(conexion):
            with contextlib.suppress(OSError, struct.error, ValueError, IndexError), conexion:  # quien solo mira si está abierto cuelga sin decir nada
                conexion.settimeout(5)
                with tls.wrap_socket(conexion, server_side=True) if tls else conexion as canal:
                    atender(canal)

        def bucle():
            while True:
                try:
                    conexion, _ = self.escucha.accept()
                except OSError:
                    return
                self.visitas += 1
                threading.Thread(target=conversar, args=(conexion,), daemon=True).start()
        threading.Thread(target=bucle, daemon=True).start()

    def cerrar(self):
        self.escucha.close()


class Peticion:
    def __init__(self, metodo, ruta, cabeceras, cuerpo):
        self.metodo, self.objetivo, self.cabeceras, self.cuerpo = metodo, ruta, cabeceras, cuerpo
        partes = urlsplit(ruta)
        self.ruta = partes.path
        self.args = dict(parse_qsl(partes.query, keep_blank_values=True))
        self.host = (cabeceras.get("Host") or "").rsplit(":", 1)[0]

    def __repr__(self):
        return f"{self.metodo} {self.host}{self.objetivo}"


class ServidorHTTP:
    """`responder(peticion)` devuelve (estado, [(cabecera, valor)], cuerpo en bytes)."""

    def __init__(self, responder, tls=None):
        self.peticiones = []
        laboratorio = self

        class Manejador(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _todo(self):
                largo = int(self.headers.get("Content-Length") or 0)
                peticion = Peticion(self.command, self.path, self.headers, self.rfile.read(largo))
                peticion.origen, peticion.origen_puerto = self.client_address[1], self.server.server_address[1]
                laboratorio.peticiones.append(peticion)
                estado, cabeceras, cuerpo = responder(peticion)
                bruto = [f"HTTP/1.1 {estado} X"] + [f"{k}: {v}" for k, v in cabeceras]
                if not any(k.lower() in ("content-length", "transfer-encoding") for k, _ in cabeceras):
                    bruto.append(f"Content-Length: {len(cuerpo)}")
                # Un solo envío: por separado, Nagle y el ACK retardado añaden 40 ms a cada respuesta.
                self.wfile.write("\r\n".join(bruto).encode("latin-1", "replace") + b"\r\n\r\n" + (b"" if self.command == "HEAD" else cuerpo))
                if any(k.lower() == "connection" and v == "close" for k, v in cabeceras):
                    self.close_connection = True

            do_GET = do_POST = do_HEAD = do_OPTIONS = do_TRACE = do_PUT = do_DELETE = _todo

            def log_message(self, *_):
                pass

        class Servidor(http.server.ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, *_):
                pass

        self.servidor = Servidor(("127.0.0.1", 0), Manejador)
        if tls:
            contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            contexto.load_cert_chain(*tls)
            self.servidor.socket = contexto.wrap_socket(self.servidor.socket, server_side=True, do_handshake_on_connect=False)
        self.puerto = self.servidor.server_address[1]
        threading.Thread(target=self.servidor.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.cerrar()

    def cerrar(self):
        self.servidor.shutdown()
        self.servidor.server_close()


class ProxyConnect:
    """Proxy HTTP que solo abre túneles. Apunta en `pedidos` cada destino y siempre conecta con esta máquina."""

    def __init__(self):
        self.pedidos = []
        self._escucha = socket.create_server(("127.0.0.1", 0))
        self.puerto = self._escucha.getsockname()[1]
        threading.Thread(target=self._bucle, daemon=True).start()

    def cerrar(self):
        self._escucha.close()

    def _bucle(self):
        while True:
            try:
                entrada, _ = self._escucha.accept()
            except OSError:
                return
            destino = entrada.recv(4096).split(b" ")[1].decode()
            self.pedidos.append(destino)
            salida = socket.create_connection(("127.0.0.1", int(destino.rsplit(":", 1)[1])))
            entrada.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            for a, b in ((entrada, salida), (salida, entrada)):
                threading.Thread(target=self._copiar, args=(a, b), daemon=True).start()

    @staticmethod
    def _copiar(a, b):
        try:
            while datos := a.recv(65_536):
                b.sendall(datos)
        except OSError:
            pass
        b.close()


def por_socks(proxy, host, puerto, orden=1):
    """Pide una conexión a un proxy SOCKS5. Devuelve (código de respuesta, conexión)."""
    conexion = socket.create_connection(("127.0.0.1", int(proxy.rsplit(":", 1)[1])), 5)
    conexion.sendall(b"\5\1\0")
    assert conexion.recv(2) == b"\5\0"
    try:
        ip = ipaddress.ip_address(host)
        destino = bytes([1 if ip.version == 4 else 4]) + ip.packed
    except ValueError:
        destino = bytes([3, len(host)]) + host.encode()
    conexion.sendall(bytes([5, orden, 0]) + destino + struct.pack(">H", puerto))
    return conexion.recv(10)[1], conexion


def certificado(carpeta, cn="ojo.test", sans=("DNS:ojo.test",), desde="20260101000000Z", hasta="20360101000000Z"):
    """Crea un certificado autofirmado y devuelve (ruta_cert, ruta_clave). Compatible con OpenSSL 3.0+."""
    from datetime import datetime, timezone
    cert, clave = Path(carpeta) / f"{cn}.pem", Path(carpeta) / f"{cn}.key"
    orden = [
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-keyout", str(clave), "-out", str(cert), "-subj", f"/O=Laboratorio/CN={cn}",
        "-addext", "subjectAltName=" + ",".join(sans),
    ]
    res = subprocess.run([*orden, "-not_before", desde, "-not_after", hasta], capture_output=True)
    if res.returncode != 0:
        # OpenSSL < 3.2 no admite -not_before/-not_after en req; ca/x509 sí admite -days en 3.0.x.
        t_hasta = datetime.strptime(hasta, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
        ahora = datetime.now(timezone.utc)
        if t_hasta <= ahora:
            # Certificado caducado usando openssl ca temporal con -startdate/-enddate.
            ca_dir = Path(carpeta) / f".ca_{cn}"
            ca_dir.mkdir(exist_ok=True)
            (ca_dir / "index.txt").write_text("")
            (ca_dir / "serial").write_text("01\n")
            csr = Path(carpeta) / f"{cn}.csr"
            ext = ca_dir / "ext.cnf"
            ext.write_text(f"subjectAltName={','.join(sans)}\n")
            cnf = ca_dir / "ca.cnf"
            cnf.write_text(
                f"[ca]\ndefault_ca=d\n[d]\ndir={ca_dir}\ndatabase={ca_dir}/index.txt\n"
                f"new_certs_dir={ca_dir}\nserial={ca_dir}/serial\ncertificate={cert}\nprivate_key={clave}\n"
                "default_md=sha256\npolicy=p\nunique_subject=no\n[p]\ncommonName=supplied\norganizationName=optional\n"
            )
            subprocess.run([*orden, "-days", "365"], check=True, capture_output=True)
            subprocess.run(["openssl", "req", "-new", "-key", str(clave), "-subj", f"/O=Laboratorio/CN={cn}", "-out", str(csr)], check=True, capture_output=True)
            subprocess.run(["openssl", "ca", "-batch", "-config", str(cnf), "-extfile", str(ext),
                            "-startdate", desde[2:], "-enddate", hasta[2:], "-in", str(csr), "-out", str(cert)],
                           check=True, capture_output=True)
        else:
            dias = max(1, (t_hasta - ahora).days)
            subprocess.run([*orden, "-days", str(dias)], check=True, capture_output=True)
    return str(cert), str(clave)


def carpeta_temporal(caso):
    temporal = tempfile.TemporaryDirectory()
    caso.addCleanup(temporal.cleanup)
    return Path(temporal.name)
