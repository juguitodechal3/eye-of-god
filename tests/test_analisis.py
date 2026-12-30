import random
import string
import time
import unittest

from ojodedios.analisis.claves import contrasenas, en_un_fichero
from ojodedios.analisis.comparar import lo_dicho
from ojodedios.analisis.firmas import los_jwt
from ojodedios.analisis.html import leer_pagina
from ojodedios.analisis.js import cubos, endpoints, mapa_de_fuentes, nombres_en_texto, ofuscado, secretos
from ojodedios.analisis.parametros import clasificar, es_estatica, es_peligrosa, forma
from ojodedios.analisis.web import sin_nombre, huella_cuerpo, murmur3
from ojodedios.firmas.exposiciones import EXPOSICIONES
from ojodedios.firmas.tecnologias import detectar
from ojodedios.red import Respuesta

HTML = """<!doctype html><html><head><title> Panel
 &amp; Cía </title><base href="/app/"><meta name="generator" content="WordPress 6.4.2">
<link rel="shortcut icon" href="img/f.ico"><script src="//cdn.test/jquery-1.12.4.min.js"></script><script src="js/app.js"></script>
<script>var api="/api/v1/usuarios";</script></head><body><!-- TODO: quitar usuario demo -->
<a href="uno?x=1#ancla">1</a><a href="/dos">2</a><a href="javascript:void(0)">3</a><a href="mailto:a@b.c">4</a><a href="https://otra.test/">5</a>
<iframe src="marco.html"></iframe>
<form action="buscar" method="post"><input name="q" value="hola"><input type="password" name="clave"><input type="file" name="adjunto"><select name="orden"></select><textarea name="nota"></textarea></form>
<form><input name="sin_accion"></form></body>"""


class Pagina(unittest.TestCase):
    def setUp(self):
        self.p = leer_pagina(HTML, "https://ojo.test/app/inicio")

    def test_titulo_y_generador(self):
        self.assertEqual(self.p.titulo, "Panel & Cía")
        self.assertEqual(self.p.generador, "WordPress 6.4.2")

    def test_enlaces_absolutos_sin_ancla_y_solo_http(self):
        self.assertEqual(self.p.enlaces, ["https://ojo.test/app/uno?x=1", "https://ojo.test/dos", "https://otra.test/",
                                          "https://ojo.test/app/marco.html"])

    def test_scripts_e_icono(self):
        self.assertEqual(self.p.scripts, ["https://cdn.test/jquery-1.12.4.min.js", "https://ojo.test/app/js/app.js"])
        self.assertEqual(self.p.icono, "https://ojo.test/app/img/f.ico")
        self.assertIn("/api/v1/usuarios", self.p.en_linea)

    def test_formularios(self):
        f = self.p.formularios[0]
        self.assertEqual((f["accion"], f["metodo"]), ("https://ojo.test/app/buscar", "POST"))
        self.assertEqual([c["nombre"] for c in f["campos"]], ["q", "clave", "adjunto", "orden", "nota"])
        self.assertTrue(f["fichero"] and f["clave"])
        self.assertEqual(self.p.formularios[1]["accion"], "https://ojo.test/app/inicio")
        self.assertEqual(self.p.formularios[1]["metodo"], "GET")

    def test_comentarios(self):
        self.assertEqual(self.p.comentarios, ["TODO: quitar usuario demo"])

    def test_html_roto_no_lanza(self):
        for roto in ("<a href='x", "<form><input name=>", "<![CDATA[", "<a href='http://[::1'>x</a>", "\x00<title>"):
            leer_pagina(roto, "https://ojo.test/")


class JavaScript(unittest.TestCase):
    def test_endpoints(self):
        codigo = """fetch("/api/v2/pedidos?id="+n); axios.get('https://api.ojo.test/v1/x'); let u=`/admin/borrar`;
        const t="text/html", f="MM/DD/YYYY", r="/", z="application/json", rel="api/interno/lista", php='cuenta/ver.php?id=1';"""
        self.assertEqual(endpoints(codigo), ["/api/v2/pedidos?id=", "https://api.ojo.test/v1/x", "/admin/borrar",
                                             "api/interno/lista", "cuenta/ver.php?id=1"])

    def test_secretos_reconocidos(self):
        # Valores inventados con el formato de cada proveedor, partidos para no parecer credenciales reales.
        casos = {
            "clave de acceso de AWS": "AKIA" + "Q3EGRTLB7XWN2VKD",
            "token de GitHub": "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
            "clave secreta de Stripe": "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc",
            "token de Slack": "xoxb-" + "204837561920-abQdefRBCtEF",
            "cadena de conexión con contraseña": "postgres://app:" + "s3cr3t0@db.interno:5432/x",
        }
        for tipo, valor in casos.items():
            with self.subTest(tipo):
                self.assertEqual([(s.tipo, s.valor) for s in secretos(f'var k = "{valor}";')], [(tipo, valor)])

    def test_clave_privada_exige_contenido(self):
        cuerpo = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7" * 3
        self.assertEqual(len(secretos(f"-----BEGIN PRIVATE KEY-----\\n{cuerpo}\\n-----END PRIVATE KEY-----")), 1)
        self.assertEqual(secretos('if (s.indexOf("-----BEGIN PRIVATE KEY-----") > -1) {}'), [])

    def test_secreto_generico_segun_su_entropia(self):
        self.assertEqual([s.valor for s in secretos('client_secret: "k8Jz2QpX9vLm4RtY7wBn"')], ["k8Jz2QpX9vLm4RtY7wBn"])

    def test_no_confunde_textos_normales_con_secretos(self):
        for inocente in ('password: "auth.login.password.label"', 'api_key: "YOUR_API_KEY_GOES_HERE"', 'secret_key = "xxxxxxxxxxxxxxxxxxxx"',
                         'password:"Introduce tu contraseña actual"', '"AKIAIOSFODNN7EXAMPLE"', 'pk_live_' + '4eC39HqLyjWDarjtT1zdp7dc',
                         'access_token: "access_token_placeholder"'):
            self.assertEqual(secretos(inocente), [], inocente)

    def test_reconoce_el_codigo_ofuscado(self):
        normal = "function a(b,c){return b+c};var d=0x1f4,e='_0xab12cd';" * 40
        self.assertFalse(ofuscado(normal.replace("_0xab12cd", "x")))
        self.assertFalse(ofuscado("var _0x1234=1;" + "function f(){}" * 500))  # una mención suelta no lo es
        self.assertTrue(ofuscado("".join(f"var _0x{n:06x}=_0x{n + 1:06x}(0x{n:x},'aB3');" for n in range(0x10000, 0x10030))))

    def test_del_codigo_ofuscado_no_salen_rutas_de_texto_cifrado(self):
        sopa = "".join(f"var _0x{n:06x}=_0x{n + 1:06x}(0x{n:x});" for n in range(0x10000, 0x10030))
        rutas = "f('v2/dGfZdISkb','/W4ddThRcTS','/api/clientes','https://ojo.test/Alta')"
        self.assertEqual(endpoints(sopa + rutas), ["/api/clientes", "https://ojo.test/Alta"])
        self.assertIn("v2/dGfZdISkb", endpoints(rutas))

    def test_mapa_de_fuentes(self):
        self.assertEqual(mapa_de_fuentes("x();\n//# sourceMappingURL=app.js.map", "https://ojo.test/js/app.js"), "https://ojo.test/js/app.js.map")
        self.assertEqual(mapa_de_fuentes("//# sourceMappingURL=data:application/json;base64,AA", "https://ojo.test/a.js"), "")

    def test_nombres_en_texto(self):
        texto = "https://API.ojo.test/x cdn.ojo.test. malojo.test ojo.test.evil.net u002fstatic.ojo.test %2f%2fimg.ojo.test"
        self.assertEqual(nombres_en_texto(texto, ["ojo.test"]), {"api.ojo.test", "cdn.ojo.test", "static.ojo.test", "img.ojo.test"})

    def test_cubos_de_almacenamiento(self):
        texto = "https://acme-fotos.s3.eu-west-1.amazonaws.com/a.png https://s3.amazonaws.com/acme-copias/b https://storage.googleapis.com/acme-gcs/c https://acmedatos.blob.core.windows.net/pub/d"
        self.assertEqual(cubos(texto), {"s3:acme-fotos", "s3:acme-copias", "gcs:acme-gcs", "azure:acmedatos"})


class CodigoHostil(unittest.TestCase):
    """Un fichero preparado para ello no debe poder colgar el análisis."""

    def medir(self, texto):
        pagina = leer_pagina("", "https://ojo.test/")
        r = Respuesta("GET", "https://ojo.test/", 200, [("Content-Type", "text/html")], texto.encode())
        for nombre, funcion in {"endpoints": lambda: endpoints(texto), "secretos": lambda: secretos(texto), "cubos": lambda: cubos(texto),
                                "nombres": lambda: nombres_en_texto(texto, ["ojo.test"]), "huella": lambda: huella_cuerpo(texto, "ojo.test"),
                                "tecnologias": lambda: detectar(r, pagina), "pagina": lambda: leer_pagina(texto, "https://ojo.test/"),
                                "mapa": lambda: mapa_de_fuentes(texto, "https://ojo.test/")}.items():
            inicio = time.thread_time()  # de CPU: que no dependa de lo ocupada que esté la máquina
            funcion()
            self.assertLess(time.thread_time() - inicio, 1.0, nombre)

    def test_bloque_base64_enorme(self):
        azar = random.Random(1)
        self.medir("var a='" + "".join(azar.choices(string.ascii_letters + string.digits + "+/", k=400_000)) + "'")

    def test_repeticiones_patologicas(self):
        for trozo in ("a.", "a-", "<a href='", "//", "http://a:", "grafanaBootData ", "\"/", "aws secret ", "eyJ", "-----BEGIN PRIVATE KEY-----"):
            with self.subTest(trozo):
                self.medir(trozo * (300_000 // len(trozo)))


class Parametros(unittest.TestCase):
    def test_clasifica_por_nombre_y_por_valor(self):
        self.assertIn("redireccion", clasificar("next", "/inicio"))
        self.assertIn("ssrf", clasificar("webhook", ""))
        self.assertIn("lfi", clasificar("template", "a.html"))
        self.assertIn("idor", clasificar("user_id", "42"))
        self.assertIn("ssrf", clasificar("cosa", "https://x.test/a.png"))
        self.assertEqual(clasificar("color", "rojo"), [])

    def test_forma_agrupa_urls_equivalentes(self):
        self.assertEqual(forma("https://ojo.test/item/12?id=1&b=2"), forma("https://ojo.test/item/977?b=9&id=8"))
        self.assertEqual(forma("https://ojo.test/u/3f2504e0-4f89-11d3-9a0c-0305e82c3301"), forma("https://ojo.test/u/6fa459ea-ee8a-3ca4-894e-db77e160355e"))
        self.assertNotEqual(forma("https://ojo.test/item/12"), forma("https://ojo.test/item/12/editar"))
        self.assertNotEqual(forma("https://ojo.test/item?id=1"), forma("https://ojo.test/item?ref=1"))


    def test_enlaces_que_no_se_deben_pulsar(self):
        for url in ("/logout", "/log-out", "/cuenta/borrar", "/x?accion=eliminar", "/api/user/1/delete", "/cerrar-sesion", "/unsubscribe?t=1", "/SignOut"):
            self.assertTrue(es_peligrosa("https://ojo.test" + url), url)
        for url in ("/rebajas", "/dropdown", "/blog/undeleted", "/resetas-de-cocina", "/catalogo?orden=1"):
            self.assertFalse(es_peligrosa("https://ojo.test" + url), url)

    def test_ficheros_estaticos(self):
        self.assertTrue(es_estatica("https://ojo.test/a/b.PNG?v=1"))
        self.assertFalse(es_estatica("https://ojo.test/a/app.js"))
        self.assertFalse(es_estatica("https://ojo.test/png"))


class Huellas(unittest.TestCase):
    def test_murmur3_como_lo_calcula_shodan(self):
        # Vectores publicados de MurmurHash3 x86 32 bits, con signo.
        self.assertEqual(murmur3(b""), 0)
        self.assertEqual(murmur3(b"hello"), 613153351)
        self.assertEqual(murmur3(b"hello, world"), 345750399)
        self.assertEqual(murmur3(b"test"), 0xBA6BD213 - 2**32)
        self.assertEqual(murmur3(b"The quick brown fox jumps over the lazy dog"), 776992547)

    def test_huella_ignora_lo_que_cambia_en_cada_peticion(self):
        a = huella_cuerpo("<p>Hola a.ojo.test</p><input value='8f3a9c1b2d4e5f60'> 12:33:01", "a.ojo.test")
        b = huella_cuerpo("<p>Hola b.ojo.test</p><input value='00aa11bb22cc33dd'> 18:07:55", "b.ojo.test")
        self.assertEqual(a, b)
        self.assertNotEqual(a, huella_cuerpo("<p>Adiós a.ojo.test</p>", "a.ojo.test"))

    def test_quita_el_nombre_del_sitio_sin_romper_otros_que_acaban_igual(self):
        for texto, queda in (("http://i.x.htb/a", "http:///a"), ("http://api.x.htb/", "http://api.x.htb/"), ("www.i.x.htb", "www."), ("i.x.htb.es", ".es"), ("I.X.HTB", ""),
                             ("mi-i.x.htb", "mi-i.x.htb"), ("i.x.htbs", "i.x.htbs")):
            with self.subTest(texto):
                self.assertEqual(sin_nombre(texto, "i.x.htb"), queda)

    def tecnologias(self, cabeceras=(), html=""):
        r = Respuesta("GET", "https://ojo.test/", 200, [("Content-Type", "text/html"), *cabeceras], html.encode())
        return detectar(r, leer_pagina(html, r.url))

    def test_reconoce_un_cuaderno_marimo_por_su_acceso_o_por_su_editor(self):
        self.assertEqual(self.tecnologias(html="<title>marimo</title><form action='/auth/login'>")["marimo"], "")
        self.assertEqual(self.tecnologias(html='<div data-x></div><marimo-version data-version="0.20.4" hidden></marimo-version>')["marimo"], "0.20.4")
        self.assertNotIn("marimo", self.tecnologias(html="<title>El marimo, un alga del lago Akan</title>"))

    def test_versiones_desde_cabeceras(self):
        t = self.tecnologias([("Server", "Apache/2.4.49 (Unix)"), ("X-Powered-By", "PHP/8.1.2"), ("Set-Cookie", "laravel_session=x")])
        self.assertEqual((t["Apache"], t["PHP"]), ("2.4.49", "8.1.2"))
        self.assertIn("Laravel", t)

    def test_versiones_desde_el_html(self):
        t = self.tecnologias(html=HTML)
        self.assertEqual((t["WordPress"], t["jQuery"]), ("6.4.2", "1.12.4"))

    def test_reconoce_las_aplicaciones_mas_corrientes_y_su_version(self):
        for cabeceras, html, nombre, version in (
                ([("Server", "MiniServ/1.910")], "", "Webmin", "1.910"),
                ([("Server", "PRTG/18.1.37.13946")], "", "PRTG", "18.1.37.13946"),
                ([("Server", "HFS 2.3")], "", "HttpFileServer", "2.3"),
                ([("Server", "Nexus/3.21.1-01 (OSS)")], "", "Nexus", "3.21.1"),
                ([("Server", "CUPS/2.4 IPP/2.1")], "", "CUPS", "2.4"),
                ([("Server", "MinIO")], "", "MinIO", ""),
                ([("Server", "Splunkd")], "", "Splunk", ""),
                ([("X-Version-Id", "7.8.0.7.8.0.abc.false")], "", "Mattermost", "7.8.0"),
                ([("X-ClickHouse-Server-Display-Name", "db")], "", "ClickHouse", ""),
                ([], "<title>Apache Tomcat/9.0.30</title>", "Apache Tomcat", "9.0.30"),
                ([], "<script src='jsLoader.php?ver=5.0.17&amp;lang=en_GB'></script>", "Zabbix", "5.0.17"),
                ([], "<title>Login to Cacti</title><div class='versionInfo'>Version 1.2.22 | (c) 2004-2022 - The Cacti Group</div>", "Cacti", "1.2.22"),
                ([], "<title>Login - Adminer</title><a>Adminer</a> <span class='version'>4.7.7</span>", "Adminer", "4.7.7"),
                ([], "<div align='center'>Openfire, Version: 4.7.4 </div>", "Openfire", "4.7.4"),
                ([], '<script>window.gradio_config = {"version":"3.41.2","mode":"blocks"}</script>', "Gradio", "3.41.2"),
                ([], "<title>Flowise - Build AI Agents, Visually</title>", "Flowise", ""),
                ([], "<title>n8n.io - Workflow Automation</title>", "n8n", ""),
                ([], "<title>RabbitMQ Management</title>", "RabbitMQ", ""),
                ([], "<title>Sign In - Airflow</title>", "Apache Airflow", ""),
                ([], "<title>GLPI - Authentication</title>", "GLPI", "")):
            with self.subTest(nombre):
                self.assertEqual(self.tecnologias(cabeceras, html).get(nombre), version)

    def test_pagina_neutra_no_inventa_tecnologias(self):
        self.assertEqual(self.tecnologias(html="<title>Hola</title><p>Usamos react y php en la empresa</p>"), {})
        self.assertEqual(self.tecnologias(html="<title>Blog</title><p>Cómo instalar Zabbix, Openfire, Gradio, n8n, Adminer, Flowise y GLPI en Apache Tomcat</p>"), {})


class LoQueSeVe(unittest.TestCase):
    def dice(self, texto):
        return lo_dicho(Respuesta("GET", "https://a.acme.com/", 200, [], texto.encode()))

    def test_ni_etiquetas_ni_guiones_ni_comentarios(self):
        self.assertEqual(self.dice("<h1 class='grande'>Hola</h1><SCRIPT>let nada = 1</script ><style>b{}</style><!-- <b>callado</b> --><p>Zeus &amp; Hera 27</p>"), {"hola", "zeus", "hera", "27"})

    def test_lo_que_se_abre_y_no_se_cierra_no_tapa_lo_demas(self):
        """Dentro de un JSON los cierres van escritos «<\\/script>»."""
        self.assertLessEqual({"zeus", "78554477"}, self.dice('{"html": "<script>nada<\\/script><!-- a medias", "nombre": "Zeus", "dni": 78554477}'))


class FicherosDeVariables(unittest.TestCase):
    patron = next(e.patron for e in EXPOSICIONES if e.tipo == "env-expuesto")

    def test_reconoce_un_env_de_verdad(self):
        for texto in ("A_KEY=1\n", "\n\n\nDB_HOST=x\nDB_PASS=y\n", "# nota \r\n#\t\r\n\r\nexport DB_HOST=x\r\n\r\n# otra\r\n  DB_PASS = y\r\n", "DB_HOST=x\n# una línea suelta\nlo que sea\nDB_PASS=y"):
            self.assertTrue(self.patron.search(texto.encode()), texto)
        for texto in ("<html>\nA_KEY=1\nB_KEY=2\n", "DB_HOST=x\ny nada más que texto\n", "hola\nDB_HOST=x\nDB_PASS=y\n", "\n" * 60 + "<html>", "# \n" * 60 + "<html>"):
            self.assertFalse(self.patron.search(texto.encode()), texto)


class Sesiones(unittest.TestCase):
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3In0.c2VsbG9kZXBydWViYQ"

    def test_encuentra_los_jwt_vayan_pegados_a_lo_que_vayan(self):
        for texto in ('{"t":"%s"}', "\\u0022%s\\u0022", "%%22%s%%22", "hoja\\n%s", "Bearer %s", "a.b.%s", "%s"):
            self.assertEqual(los_jwt(texto % self.jwt), {self.jwt}, texto)
            self.assertIn(self.jwt, [s.valor for s in secretos(texto % self.jwt)], texto)
        self.assertEqual(los_jwt(f"{self.jwt} {self.jwt}x eyJhbGci eyJhbGci.eyJzdWIi"), {self.jwt, self.jwt + "x"})


class Rapidez(unittest.TestCase):
    def test_un_texto_hecho_a_mala_idea_no_para_la_busqueda_de_contrasenas(self):
        antes = time.monotonic()
        for texto in ("a.b-" * 40_000, "clave" * 30_000, "password " * 15_000, "net use " * 20_000, "<clave" * 25_000, "key='" * 30_000, "a://" * 40_000, "pwd=" * 40_000):
            contrasenas(texto)
            en_un_fichero(texto)
        self.assertLess(time.monotonic() - antes, 6)


if __name__ == "__main__":
    unittest.main()
