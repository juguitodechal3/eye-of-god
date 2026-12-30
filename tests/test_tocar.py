"""Pruebas que cambian cosas: solo si se pide, solo en redes privadas y recogiendo lo que se deja."""

import json
import re
import socket
import unittest
from unittest import mock

from ojodedios import plantillas
from ojodedios.fases import cuentas, tocar
from ojodedios.modelo import pasos
from ojodedios.pasarela import Pasarela
from ojodedios.sesion import Cuenta
from tests.laboratorio import ServidorHTTP, carpeta_temporal
from tests.objetivo import contexto_de_web
from tests.test_servicios import ConServicios, un_smb
from tests.test_vulns import NucleiDeMentira

HTML = [("Content-Type", "text/html")]
PLANO = [("Content-Type", "text/plain")]


def ejecutar_php(datos: bytes) -> bytes:
    """Lo justo de PHP para saber si alguien lo ha ejecutado."""
    return re.sub(rb"<\?php echo (\d+)\*(\d+);\?>", lambda m: str(int(m[1]) * int(m[2])).encode(), datos)


class Subidas(unittest.TestCase):
    def web(self, guarda=True, ejecuta=(".php",), acepta=lambda nombre, tipo, datos: True, carpeta="/uploads/", renombra=None, dice=True, put=False, borra=True, **opciones):
        """Una web con un formulario para subir ficheros, y quizá con PUT."""
        self.subidos = {}

        def responder(p):
            if p.metodo == "PUT":
                if not put or not p.ruta.startswith(put):
                    return 405, HTML, b""
                self.subidos[p.ruta] = p.cuerpo
                return 201, HTML, b""
            if p.metodo == "DELETE":
                return (204, HTML, b"") if borra and self.subidos.pop(p.ruta, None) is not None else (405, HTML, b"")
            if p.ruta in self.subidos:
                datos = self.subidos[p.ruta]
                if p.ruta.endswith(tuple(ejecuta)) and ejecuta:
                    return 200, HTML, ejecutar_php(datos)
                return 200, HTML if p.ruta.endswith((".html", ".svg")) else PLANO, datos
            if p.ruta == "/subir" and p.metodo == "POST":
                nombre, tipo, datos = re.search(rb'name="foto"; filename="([^"]+)"\r\nContent-Type: (\S+)\r\n\r\n(.*?)\r\n--', p.cuerpo, re.S).groups()
                nombre = nombre.decode()
                self.assertIn(b'name="ficha"\r\n\r\nabc', p.cuerpo)
                if not acepta(nombre, tipo.decode(), datos):
                    return 200, HTML, b"Ese tipo no vale"
                destino = carpeta + (renombra(nombre) if renombra else nombre)
                if guarda:
                    self.subidos[destino] = datos
                return 200, HTML, f"<p>Hecho. <img src='{destino}'></p>".encode() if dice else b"Hecho"
            if p.ruta in ("/", "/subir"):
                return 200, HTML, b"<form action=/subir method=post enctype=multipart/form-data><input type=hidden name=ficha value=abc><input type=file name=foto><button>Subir</button></form>"
            return 404, HTML, b"No"
        self.servidor = ServidorHTTP(responder)
        self.addCleanup(self.servidor.cerrar)
        self.base = f"http://127.0.0.1:{self.servidor.puerto}"
        ctx = contexto_de_web(self, self.servidor.puerto, "/subir", **{"tocar": True, **opciones})
        ctx.estado.webs[self.base]["ip"] = "127.0.0.1"
        ctx.estado.formularios.append({"pagina": self.base + "/", "accion": self.base + "/subir", "metodo": "POST", "fichero": True, "clave": False, "botones": "Subir",
                                       "campos": [{"nombre": "ficha", "tipo": "hidden", "valor": "abc"}, {"nombre": "foto", "tipo": "file", "valor": ""}]})
        return ctx

    def hallazgos(self, ctx):
        self.resumen = tocar.ejecutar(ctx)
        return {(h.tipo, h.severidad, h.parametro) for h in ctx.estado.hallazgos.values()}

    def mandado(self):
        return [p for p in self.servidor.peticiones if p.metodo in ("POST", "PUT", "DELETE")]

    def test_un_programa_subido_que_se_ejecuta_es_critico(self):
        ctx = self.web()
        self.assertEqual(self.hallazgos(ctx), {("subida-sin-control", "critica", "foto")})
        [h] = ctx.estado.hallazgos.values()
        self.assertEqual(h.confianza, "confirmada")
        self.assertEqual([p.que for p in pasos(h.reproducir)], ["abre", "sube", "orden"])
        self.assertNotRegex(json.dumps(vars(h)), r"system|exec\(|passthru|shell")  # la prueba solo multiplica dos números

    def test_se_salta_los_filtros_de_siempre(self):
        for titulo, acepta, ejecuta in (("solo mira el tipo", lambda n, t, d: t.startswith("image/"), (".php",)), ("solo mira el principio", lambda n, t, d: d.startswith(b"GIF89a"), (".php",)),
                                        ("no quiere .php", lambda n, t, d: not n.endswith(".php"), (".phtml",))):
            with self.subTest(titulo):
                self.assertIn(("subida-sin-control", "critica", "foto"), self.hallazgos(self.web(acepta=acepta, ejecuta=ejecuta)))

    def test_lo_encuentra_aunque_no_diga_donde_lo_ha_dejado_o_le_cambie_el_nombre(self):
        self.assertIn("critica", {s for _, s, _ in self.hallazgos(self.web(dice=False))})
        self.assertIn("critica", {s for _, s, _ in self.hallazgos(self.web(renombra=lambda n: "f8a1" + n[n.rindex("."):]))})

    def test_si_no_se_ejecuta_pero_abre_una_pagina_ajena_es_medio(self):
        self.assertEqual(self.hallazgos(self.web(ejecuta=())), {("subida-sin-control", "media", "foto")})

    def test_si_solo_admite_imagenes_no_hay_fallo(self):
        self.assertEqual(self.hallazgos(self.web(acepta=lambda n, t, d: n.endswith((".png", ".gif", ".jpg")) and n.count(".") == 1)), set())

    def test_subir_con_put_y_recogerlo(self):
        ctx = self.web(put="/", acepta=lambda *_: False)
        self.assertEqual(self.hallazgos(ctx), {("subida-put", "critica", "")})
        self.assertEqual(self.subidos, {})
        self.assertFalse([n for n in ctx.estado.notas if "ojo" in n])

    def test_si_no_se_puede_recoger_dice_donde_ha_quedado(self):
        ctx = self.web(put="/", acepta=lambda *_: False, borra=False)
        self.hallazgos(ctx)
        [quedan] = [d for d in ctx.estado.dejado if d["accion"] == self.base + "/"]
        self.assertEqual({self.base + r for r in self.subidos}, set(quedan["textos"]))

    def test_apunta_lo_que_ha_subido(self):
        ctx = self.web()
        self.hallazgos(ctx)
        [dejado] = ctx.estado.dejado
        self.assertEqual((dejado["pagina"], dejado["envios"]), (self.base + "/", len([p for p in self.mandado() if p.metodo == "POST"])))
        self.assertTrue(all("ojo" in t for t in dejado["textos"]))

    def test_tambien_dentro_de_una_cuenta(self):
        """Lo de cambiar la foto del perfil suele estar detrás de la contraseña."""
        dentro, subidos = "sid=a", {}

        def responder(p):
            if p.ruta in subidos:
                return 200, HTML, ejecutar_php(subidos[p.ruta])
            if p.cabeceras.get("Cookie") != dentro:
                return 401, HTML, b"Entra"
            if p.metodo == "POST":
                nombre, datos = re.search(rb'filename="([^"]+)"\r\nContent-Type: \S+\r\n\r\n(.*?)\r\n--', p.cuerpo, re.S).groups()
                subidos["/fotos/" + nombre.decode()] = datos
                return 200, HTML, b"<img src=/fotos/%s>" % nombre
            return 200, HTML, b"<h1>Hola, Ana</h1><form action=/perfil method=post enctype=multipart/form-data><input type=file name=foto></form>"
        servidor = ServidorHTTP(responder)
        self.addCleanup(servidor.cerrar)
        ctx = contexto_de_web(self, servidor.puerto, tocar=True)
        [(base, web)] = ctx.estado.webs.items()
        web["ip"], ctx.cuentas = "127.0.0.1", [Cuenta(base + "/perfil", pegado=dentro)]
        with mock.patch.object(cuentas.ciegas, "probar"), mock.patch.object(cuentas.escondidos, "probar"):
            cuentas.ejecutar(ctx)
        [h] = [h for h in ctx.estado.hallazgos.values() if h.tipo == "subida-sin-control"]
        self.assertEqual((h.severidad, "sid=a" in json.dumps(vars(h))), ("critica", False))

    def test_sin_pedirlo_no_se_toca_nada(self):
        self.assertEqual(self.hallazgos(self.web(put="/", tocar=False)), set())
        self.assertEqual(self.mandado(), [])

    def test_en_internet_no_se_toca_nada_aunque_se_pida(self):
        ctx = self.web(put="/")
        ctx.estado.webs[self.base]["ip"] = "93.184.216.34"
        self.assertEqual(self.hallazgos(ctx), set())
        self.assertEqual(self.mandado(), [])
        self.assertTrue(any("internet" in n for n in ctx.estado.notas))

    def test_quien_se_puede_tocar(self):
        ctx = self.web()
        self.assertEqual([ip for ip in ("10.10.11.5", "192.168.1.8", "127.0.0.1", "fd00::1", "8.8.8.8", "2606:4700::1", "", "no-es-una-ip") if ctx.se_toca(ip)], ["10.10.11.5", "192.168.1.8", "127.0.0.1", "fd00::1"])


class Nuclei(NucleiDeMentira):
    def plantilla(self, ctx, ruta, nombre="X", etiquetas="cve", cuerpo='http:\n  - method: PUT\n    path:\n      - "{{BaseURL}}/x"\n'):
        fichero = ctx.carpeta / "propias" / ruta
        fichero.parent.mkdir(parents=True, exist_ok=True)
        fichero.write_text(f"id: {fichero.stem}\ninfo:\n  name: {nombre}\n  severity: high\n  tags: {etiquetas}\n{cuerpo}")

    def veces(self, ctx, **extra):
        self.lanzar(ctx, plantillas=False, **extra)
        lineas = (ctx.carpeta / "veces").read_text().splitlines() if (ctx.carpeta / "veces").exists() else []
        return [(l.split("|")[0].split(), sorted(x.removesuffix(".yaml") for x in l.split("|")[1].split())) for l in lineas]

    def preparar(self, **opciones):
        o, ctx = self.con_sitios(**opciones)
        for w in ctx.estado.webs.values():
            w["ip"] = "127.0.0.1"
        self.plantilla(ctx, "http/mira.yaml", cuerpo="http:\n  - method: GET\n")
        self.plantilla(ctx, "http/sube.yaml", nombre="X - Arbitrary File Upload")
        self.plantilla(ctx, "http/intrusa.yaml", etiquetas="cve,intrusive")
        self.plantilla(ctx, "http/tumba.yaml", etiquetas="dos")
        self.plantilla(ctx, "http/fuerza.yaml", etiquetas="bruteforce")
        self.plantilla(ctx, "http/borra.yaml", nombre="X - Arbitrary File Deletion")
        return o, ctx

    def test_las_que_tocan_van_al_final_y_solo_si_se_pide(self):
        _, ctx = self.preparar(tocar=True)
        self.assertEqual([p for _, p in self.veces(ctx)], [["mira"], ["intrusa", "sube"]])
        args = (ctx.carpeta / "args").read_text().split("\n")
        prohibidas = args[args.index("-etags") + 1].split(",")
        self.assertTrue({"dos", "bruteforce", "fuzz", "default-login"} <= set(prohibidas))
        self.assertNotIn("intrusive", prohibidas)
        self.assertTrue(any("nuclei" in n and "cambian" in n for n in ctx.estado.notas))
        _, ctx = self.preparar()
        self.assertEqual([p for _, p in self.veces(ctx)], [["mira"]])

    def test_a_internet_no_van_nunca(self):
        _, ctx = self.preparar(tocar=True)
        for w in ctx.estado.webs.values():
            w["ip"] = "93.184.216.34"
        self.assertEqual([p for _, p in self.veces(ctx)], [["mira"]])

    def test_su_pasarela_no_deja_salir_de_la_red_privada(self):
        _, ctx = self.preparar(tocar=True, alcance="8.8.8.8\n10.0.0.7")
        with Pasarela(ctx.cliente, solo_privadas=True) as p, Pasarela(ctx.cliente) as normal:
            self.assertEqual((p.destinos("8.8.8.8", 80), p.destinos("10.0.0.7", 80)), ([], ["10.0.0.7"]))
            self.assertEqual(normal.destinos("8.8.8.8", 80), ["8.8.8.8"])

    def test_ninguna_que_rompa(self):
        raiz = carpeta_temporal(self)

        def tocan(cuerpo, nombre="X", etiquetas="cve", ruta="http/x.yaml"):
            fichero = raiz / ruta
            fichero.parent.mkdir(parents=True, exist_ok=True)
            fichero.write_text(f"id: x\ninfo:\n  name: {nombre}\n  severity: high\n  tags: {etiquetas}\n{cuerpo}")
            elegidas = plantillas.elegir(raiz, tocan=True)
            fichero.unlink()
            return bool(elegidas)
        metodo = 'http:\n  - method: %s\n    path:\n      - "{{BaseURL}}/x"\n'
        self.assertTrue(tocan(metodo % "PUT"))
        self.assertTrue(tocan(metodo % "PUT" + metodo % "DELETE"))  # recoge lo que deja
        for titulo, datos in {"solo borra": {"cuerpo": metodo % "DELETE"}, "lo dice": {"cuerpo": metodo % "PUT", "nombre": "X - Remote Shutdown"}, "restablece claves": {"cuerpo": metodo % "PUT", "nombre": "X - Admin Password Reset"},
                              "vacía la base de datos": {"cuerpo": 'tcp:\n  - inputs:\n      - data: "FLUSHALL\\r\\n"\n', "ruta": "network/x.yaml"}, "solo mira": {"cuerpo": metodo % "GET"},
                              "necesita cuenta": {"cuerpo": metodo % "PUT", "etiquetas": "authenticated"}, "borra a lo grande": {"cuerpo": metodo % "PUT" + "    body: rm -rf /var/www\n"}}.items():
            with self.subTest(titulo):
                self.assertFalse(tocan(**datos))


class Carpetas(ConServicios):
    TABLA = "[+] IP: 127.0.0.1:445\\tName: x\\n\\tDisk      \\tPermissions\\tComment\\n\\t----      \\t-----\\t-------\\n\\tDatos      \\tREAD, WRITE\\tCosas\\n"

    def con_smbmap(self, **opciones):
        carpeta = carpeta_temporal(self)
        (carpeta / "smbmap").write_text(f'#!/bin/sh\necho "$@" >> {carpeta}/args\nprintf "{self.TABLA}"\n')
        (carpeta / "smbmap").chmod(0o755)
        with mock.patch("ojodedios.externas.instalada", lambda n: str(carpeta / n) if n == "smbmap" else ""), mock.patch.dict("os.environ", PATH=f"{carpeta}:/usr/bin:/bin"):
            hallazgos = self.revisar(opciones={"externas": True, **opciones}, microsoft_ds=un_smb(firma=True))
        return hallazgos, (carpeta / "args").read_text()

    def test_smbmap_solo_prueba_a_escribir_si_se_pide(self):
        self.assertIn("--no-write-check", self.con_smbmap()[1])
        hallazgos, args = self.con_smbmap(tocar=True)
        self.assertNotIn("--no-write-check", args)
        self.assertEqual(hallazgos["carpeta-compartida"].severidad, "alta")

    def un_ftp(self, escribe=("/subidas",), borra=True):
        self.guardados = {}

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
                    elif orden == "LIST":
                        conexion.sendall(b"150 Va\r\n")
                        with datos, datos.accept()[0] as canal:
                            canal.sendall(b"drwxr-xr-x 2 0 0 4096 Jan 01 2024 subidas\r\n" if que.removeprefix("-a ") in ("", "/") else b"")
                        conexion.sendall(b"226 Ya\r\n")
                    elif orden == "STOR" and que.rpartition("/")[0] in escribe:
                        conexion.sendall(b"150 Va\r\n")
                        with datos, datos.accept()[0] as canal:
                            self.guardados[que] = canal.recv(1000)
                        conexion.sendall(b"226 Ya\r\n")
                    elif orden == "STOR":
                        datos.close()
                        conexion.sendall(b"550 No\r\n")
                    elif orden == "DELE":
                        conexion.sendall(b"250 Ya\r\n" if borra and self.guardados.pop(que, None) is not None else b"550 No\r\n")
                    else:
                        conexion.sendall({"USER": b"331 Clave\r\n", "PASS": b"230 Dentro\r\n"}.get(orden, b"200 Vale\r\n"))
        return atender

    def test_un_ftp_donde_cualquiera_deja_ficheros(self):
        h = self.revisar(opciones={"tocar": True}, ftp=self.un_ftp())["ftp-escritura"]
        self.assertEqual((h.severidad, h.confianza, "/subidas" in h.evidencia), ("alta", "confirmada", True))
        self.assertEqual(self.guardados, {})
        self.assertEqual(self.ctx.estado.dejado, [])

    def test_si_el_ftp_no_deja_borrar_dice_que_ha_quedado(self):
        self.revisar(opciones={"tocar": True}, ftp=self.un_ftp(borra=False))
        self.assertEqual(list(self.guardados), ["/" + t.split("/", 3)[3] for d in self.ctx.estado.dejado for t in d["textos"]])

    def test_sin_pedirlo_el_ftp_solo_se_lee(self):
        self.assertNotIn("ftp-escritura", self.revisar(ftp=self.un_ftp()))
        self.assertEqual(self.guardados, {})


if __name__ == "__main__":
    unittest.main()
