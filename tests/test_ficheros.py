"""Abrir los ficheros delicados que un equipo deja ver a cualquiera, y leer lo que llevan."""

import io
import json
import socket
import unittest
import zipfile
from unittest import mock

from ojodedios.analisis.claves import en_un_fichero
from ojodedios.analisis.ficheros import leer_texto
from ojodedios.informe.pagina import pagina
from tests.laboratorio import carpeta_temporal
from tests.test_servicios import ConServicios, un_smb


def comprimido(**partes):
    datos = io.BytesIO()
    with zipfile.ZipFile(datos, "w") as z:
        for nombre, texto in partes.items():
            z.writestr(nombre.replace("__", "/").replace("_xml", ".xml"), texto)
    return datos.getvalue()


class Texto(unittest.TestCase):
    def test_lee_lo_que_se_puede_leer(self):
        for titulo, datos, nombre, dice in (
                ("texto", "Año nuevo".encode(), "a.txt", "Año nuevo"), ("Windows antiguo", "Año nuevo".encode("latin-1"), "a.txt", "Año nuevo"), ("Windows", "Año nuevo".encode("utf-16"), "a.txt", "Año nuevo"),
                ("Word", comprimido(word__document_xml="<w:p><w:t>Clave</w:t></w:p><w:p><w:t>nueva &amp; buena</w:t></w:p>"), "a.docx", "Clave\nnueva & buena"),
                ("Excel", comprimido(xl__sharedStrings_xml="<si><t>usuario</t></si><si><t>zeus</t></si>"), "a.xlsx", "usuario\nzeus"),
                ("LibreOffice", comprimido(content_xml="<text:p>Hola</text:p>"), "a.odt", "Hola"), ("binario", bytes(range(256)) * 4, "a.bin", ""), ("un zip roto", b"PK\3\4roto", "a.docx", ""), ("nada", b"", "a.txt", "")):
            with self.subTest(titulo):
                self.assertEqual(leer_texto(datos, nombre), dice)

    def test_un_zip_bomba_no_llena_la_memoria(self):
        self.assertLess(len(leer_texto(comprimido(word__document_xml="<w:t>" + "a" * 30_000_000 + "</w:t>"), "a.docx")), 3_000_000)

    def test_las_contrasenas_de_los_ficheros_de_siempre(self):
        for texto, clave in (("DB_PASSWORD=Olimpo2024!", "Olimpo2024!"), ("define('DB_PASSWORD', 'Rayo#77x');", "Rayo#77x"), ('connectionString="Server=db;User Id=sa;Password=Tr1dente9;"', "Tr1dente9"),
                             ('<add key="ClaveSmtp" value="M3rcurio" />', "M3rcurio"), ("<Password><Value>Hermes!9</Value><PlainText>true</PlainText></Password>", "Hermes!9"), ('cpassword="edBSHOwhZLTjt/QS9FeIcJ83mjWA98gw9guKOhJOdcqh+ZGMeXOsQbCpZ3xUjTLfCuNH8pG5aSVYdYw/NglVmQ"', "edBSHOwhZLTjt/QS9FeIcJ83mjWA98gw9guKOhJOdcqh+ZGMeXOsQbCpZ3xUjTLfCuNH8pG5aSVYdYw/NglVmQ"),
                             ("  password: 'Ner30_o'", "Ner30_o"), ('"password": "Ap0lo-x"', "Ap0lo-x"), ("net use Z: \\\\dc\\c$ /user:zeus Fulgor!3", "Fulgor!3")):
            with self.subTest(texto[:40]):
                self.assertIn(clave, en_un_fichero(texto))
        for texto in ("password_hash($clave)", "PASSWORD=${DB_PASSWORD}", "password: null", "password=", '<input type="password" name="clave">', "if password == other:", "getPassword()"):
            with self.subTest(texto):
                self.assertEqual(en_un_fichero(texto), [])


class Abrir(ConServicios):
    def un_ftp(self, ficheros):
        lista = "".join(f"-rw-r--r-- 1 0 0 {len(d)} Jan 01 2024 {n}\r\n" for n, d in ficheros.items()).encode()
        self.pedidos = []

        def atender(conexion):
            conexion.sendall(b"220 FTP\r\n")
            datos, resto = None, b""
            while trozo := conexion.recv(1000):
                resto += trozo
                while b"\r\n" in resto:
                    linea, resto = resto.split(b"\r\n", 1)
                    orden, _, que = linea.decode().partition(" ")
                    if orden == "EPSV":
                        datos = socket.create_server(("127.0.0.1", 0))
                        conexion.sendall(b"229 Entering Extended Passive Mode (|||%d|)\r\n" % datos.getsockname()[1])
                    elif orden in ("LIST", "RETR"):
                        self.pedidos += [que] if orden == "RETR" else []
                        conexion.sendall(b"150 Va\r\n")
                        with datos, datos.accept()[0] as canal:
                            canal.sendall(lista if orden == "LIST" else ficheros[que.strip("/")])
                        conexion.sendall(b"226 Ya\r\n")
                    else:
                        conexion.sendall({"USER": b"331 Clave\r\n", "PASS": b"230 Dentro\r\n"}.get(orden, b"200 Vale\r\n"))
        return atender

    FICHEROS = {"web.config": b'<add key="ClaveSmtp" value="M3rcurio99" />', "leeme.txt": b"hola", "copia.sql": b"x" * 600_000, "claves.kdbx": bytes(range(256))}

    def test_abre_los_delicados_que_son_pequenos(self):
        hallazgos = self.revisar(ftp=self.un_ftp(self.FICHEROS))
        self.assertEqual(sorted(self.pedidos), ["/claves.kdbx", "/web.config"])
        vistos = {f["donde"].rpartition("/")[2]: f for f in self.ctx.estado.ficheros}
        self.assertEqual((self.ctx.carpeta / vistos["web.config"]["copia"]).read_bytes(), self.FICHEROS["web.config"])
        self.assertEqual((self.ctx.carpeta / vistos["web.config"]["copia"]).stat().st_mode & 0o77, 0)
        self.assertIn("ClaveSmtp", vistos["web.config"]["dentro"])
        self.assertEqual((vistos["claves.kdbx"].get("dentro"), "copia" in vistos["copia.sql"], "copia" in vistos["leeme.txt"]), ("", False, False))
        self.assertIn("web.config", hallazgos["posible-contrasena"].evidencia)
        self.assertNotIn("M3rcurio99", json.dumps(self.ctx.estado.a_dict()) + pagina(self.ctx.estado, self.ctx.carpeta))
        self.assertIn("M3rcurio99", (self.ctx.carpeta / "secretos.jsonl").read_text())

    def test_los_de_internet_no_se_abren(self):
        with mock.patch("ojodedios.fases.servicio.es_privada", return_value=False):
            hallazgos = self.revisar(ftp=self.un_ftp(self.FICHEROS))
        self.assertEqual(self.pedidos, [])
        self.assertIn("sin abrirlos", hallazgos["fichero-delicado"].descripcion)

    def test_un_nombre_con_trampa_no_sale_de_la_carpeta(self):
        self.revisar(ftp=self.un_ftp({"..\\..\\x;$(id) .env": b"DB_PASSWORD=Olimpo2024!"}))
        for f in self.ctx.estado.ficheros:
            if "copia" in f:
                self.assertRegex(f["copia"], r"^ficheros/[\w.-]+$")

    def test_los_de_windows_tambien(self):
        lista = "  Groups.xml                         AN       60  Wed Dec 30 09:43:26 2026\n"
        carpeta = carpeta_temporal(self)
        tabla = "[+] IP: 127.0.0.1:445\\tName: x\\n\\tDisk      \\tPermissions\\tComment\\n\\t----      \\t-----\\t-------\\n\\tSYSVOL      \\tREAD ONLY\\tx\\n"
        for nombre, guion in {"smbmap": f'printf "{tabla}"', "smbclient": f"""case "$*" in *get*) for u; do o="$u"; done; f=$(printf '%s' "$o" | sed 's/.*" "\\(.*\\)"$/\\1/'); echo 'cpassword="edBSHOwhZLTjt/QS9FeIcJ83mjWA98gw9guKOhJOdcqh"' > "$f";; *) cat <<'FIN'\n{lista}FIN\n;; esac"""}.items():
            (carpeta / nombre).write_text(f"#!/bin/sh\n{guion}\n")
            (carpeta / nombre).chmod(0o755)
        with mock.patch("ojodedios.externas.instalada", lambda n: str(carpeta / n) if n in ("smbmap", "smbclient") else ""), mock.patch.dict("os.environ", PATH=f"{carpeta}:/usr/bin:/bin"):
            hallazgos = self.revisar(opciones={"externas": True}, microsoft_ds=un_smb(firma=True))
        self.assertIn("Groups.xml", hallazgos["posible-contrasena"].evidencia)


if __name__ == "__main__":
    unittest.main()
