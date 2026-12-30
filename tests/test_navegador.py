"""El navegador que no se ve: lo que solo aparece al ejecutar el JavaScript, sin salirse del alcance."""

import json
import threading
import time
import unittest
from unittest import mock
from urllib.parse import urlsplit

from ojodedios import navegador
from ojodedios.analisis.puntos import Punto
from ojodedios.fases import ciegas, cuentas, escondidos, navegador as fase, rastreo, vulns
from ojodedios.modelo import pasos
from ojodedios.motor import Omitida
from ojodedios.ritmo import Cancelado
from ojodedios.sesion import Cuenta, Sesion
from tests.laboratorio import ServidorHTTP
from tests.objetivo import contexto_de_web

HTML = [("Content-Type", "text/html; charset=utf-8")]
FALTA = navegador.falta()


def sirve(paginas):
    """`paginas`: ruta sin parámetros → HTML, o función de la petición que da la respuesta entera."""
    def responder(p):
        cosa = paginas.get(p.ruta)
        if cosa is None:
            return 404, HTML, b"<p>No existe</p>"
        return cosa(p) if callable(cosa) else (200, HTML, cosa.encode())
    return responder


class ConWeb(unittest.TestCase):
    def web(self, paginas, *rutas, **opciones):
        self.servidor = self.enterContext(ServidorHTTP(sirve(paginas)))
        self.base = f"http://127.0.0.1:{self.servidor.puerto}"
        ctx = contexto_de_web(self, self.servidor.puerto, *rutas, sin=[], **opciones)
        return ctx

    def pedidas(self):
        return [(p.metodo, p.objetivo) for p in self.servidor.peticiones]


@unittest.skipIf(FALTA, FALTA)
class Visitar(ConWeb):
    def abrir(self, paginas, ruta="/", **mas):
        ctx = self.web(paginas)
        with navegador.Navegador(ctx.cliente) as nav:
            return nav.visitar(self.base + ruta, **mas)

    def test_ve_lo_que_monta_el_javascript(self):
        v = self.abrir({"/": """<title>Hola</title><div id=a></div><script>
            fetch('/api/' + ['da','tos'].join('')).then(r => r.json()).then(d => { a.innerHTML = `<a href="/ficha?id=${d.id}">x</a>` })</script>""",
                        "/api/datos": lambda p: (200, [("Content-Type", "application/json")], b'{"id": 7}')})
        self.assertEqual((v.titulo, v.url, v.error), ("Hola", f"{self.base}/", ""))
        self.assertIn('href="/ficha?id=7"', v.html)
        self.assertIn(("GET", f"{self.base}/api/datos"), v.pedidas)

    def test_no_sale_del_alcance(self):
        with ServidorHTTP(lambda p: (200, HTML, b"ajeno")) as ajeno:
            otro = f"http://127.0.0.1:{ajeno.puerto}"
            v = self.abrir({"/": f"<title>x</title><img src={otro}/a.png><iframe src={otro}/b></iframe><script>fetch('{otro}/c').catch(() => 0); new WebSocket('{otro.replace('http', 'ws')}/d')</script>", "/fuera": f"<script>location = '{otro}/e'</script>"})
            self.assertEqual(ajeno.peticiones, [])
            self.assertEqual(v.titulo, "x")

    def test_avisos_descargas_y_ventanas_no_lo_paran(self):
        v = self.abrir({"/": "<script>alert('uno'); confirm('dos'); prompt('tres'); print(); open('/otra'); setTimeout(() => { location.href = 'mailto:x@y.example' }, 100)</script><a id=d download href=/f.bin>f</a><script>d.click(); document.title='fin'</script>",
                        "/f.bin": lambda p: (200, [("Content-Type", "application/octet-stream")], b"x" * 10), "/otra": "<p>otra</p>"})
        self.assertEqual((v.avisos, v.titulo), (["uno", "dos", "tres"], "fin"))

    def test_una_pagina_que_no_acaba_nunca_se_deja(self):
        with mock.patch.object(navegador, "PLAZO", 3):
            inicio = time.monotonic()
            v = self.abrir({"/": "<title>terca</title><script>setTimeout(() => { while (true); }, 50)</script>"})
        self.assertLess(time.monotonic() - inicio, 12)
        self.assertTrue(v.error)

    def test_con_la_sesion_de_una_cuenta(self):
        ctx = self.web({"/": lambda p: (200, HTML, f"<p>{p.cabeceras.get('Cookie')}</p><script>document.title = document.cookie</script>".encode())})
        sesion = Sesion.pegada("A", self.base, "sid=dentro; tema=1")
        with navegador.Navegador(ctx.cliente) as nav:
            con, sin = nav.visitar(self.base + "/", sesion=sesion), nav.visitar(self.base + "/")
        self.assertIn("sid=dentro", con.html)
        self.assertNotIn("sid=dentro", sin.html)

    def test_hace_una_foto(self):
        ctx = self.web({"/": "<body style='background:#c00'><h1>Hola</h1>"})
        foto = ctx.carpeta / "a.jpg"
        with navegador.Navegador(ctx.cliente) as nav:
            nav.visitar(self.base + "/", foto=foto)
        datos = foto.read_bytes()
        self.assertEqual(datos[:3], b"\xff\xd8\xff")
        self.assertLess(len(datos), 100_000)  # cabe en el informe

    def test_cada_peticion_queda_apuntada_y_respeta_el_ritmo(self):
        ctx = self.web({"/": "<script>for (let i = 0; i < 12; i++) fetch('/n' + i)</script>"}, ritmo=20)
        with navegador.Navegador(ctx.cliente) as nav:
            inicio = time.monotonic()
            nav.visitar(self.base + "/")
            nav.visitar(self.base + "/")
        self.assertGreater(time.monotonic() - inicio, 26 / 20 - 0.3)
        self.assertIn(f"GET\t{self.base}/n7\t", (ctx.carpeta / "peticiones.log").read_text())

    def test_al_cancelar_se_va(self):
        ctx = self.web({"/": lambda p: (time.sleep(3), (200, HTML, b"x"))[1]})
        with navegador.Navegador(ctx.cliente) as nav:
            threading.Timer(0.3, ctx.cancelado.set).start()
            inicio = time.monotonic()
            with self.assertRaises(Cancelado):
                nav.visitar(self.base + "/")
        self.assertLess(time.monotonic() - inicio, 2.5)

    def test_varias_a_la_vez(self):
        ctx = self.web({f"/{i}": f"<title>{i}</title>" for i in range(8)})
        with navegador.Navegador(ctx.cliente) as nav:
            vistas = dict(ctx.paralelo(lambda i: nav.visitar(f"{self.base}/{i}"), range(8), hilos=4))
        self.assertEqual({i: v.titulo for i, v in vistas.items()}, {i: str(i) for i in range(8)})


class SinPiezas(ConWeb):
    def test_dice_que_falta_y_la_fase_se_salta(self):
        ctx = self.web({"/": "x"})
        with mock.patch.object(navegador.shutil, "which", return_value=None):
            self.assertIn("gtk4-broadwayd", navegador.falta())
            with self.assertRaisesRegex(Omitida, "gtk4-broadwayd"):
                fase.ejecutar(ctx)
        self.assertEqual(self.pedidas(), [])


@unittest.skipIf(FALTA, FALTA)
class LaFase(ConWeb):
    def test_anade_lo_que_descubre_y_mira_lo_que_contesta(self):
        personas = json.dumps([{"correo": "ana@olimpo.example", "password_hash": "5f4dcc3b5aa765d61d8327deb882cf99"}, {"correo": "bruno@olimpo.example", "password_hash": "7c4a8d09ca3762af61e59520943dc264"}])
        ctx = self.web({"/": "<div id=a></div><script>fetch('/a' + 'pi/v' + 2 + '/gente'); a.innerHTML = '<a href=/luna>x</a><form action=/busca><input name=q></form>'</script>",
                        "/luna": "<script>document.body.innerHTML = '<a href=\"/sol?n=1\">x</a>'</script>", "/sol": "<p>sol</p>",
                        "/api/v2/gente": lambda p: (200, [("Content-Type", "application/json")], personas.encode())}, "/")
        resumen = fase.ejecutar(ctx)
        self.assertLessEqual({f"{self.base}/api/v2/gente", f"{self.base}/luna", f"{self.base}/sol?n=1"}, set(ctx.estado.urls))
        self.assertIn("navegador", ctx.estado.urls[f"{self.base}/api/v2/gente"])
        self.assertEqual([(h.tipo, h.severidad, urlsplit(h.url).path) for h in ctx.estado.hallazgos.values()], [("datos-expuestos", "critica", "/api/v2/gente")])
        self.assertTrue(any(f["accion"] == f"{self.base}/busca" for f in ctx.estado.formularios))
        self.assertTrue((ctx.carpeta / ctx.estado.webs[self.base]["foto"]).exists())
        self.assertRegex(resumen, r"\d+ páginas?.*\d+ direcci")

    def test_no_abre_lo_que_parece_borrar_o_salir(self):
        ctx = self.web({"/": "<script>document.body.innerHTML = '<a href=/salir>x</a><a href=/borrar?id=1>y</a>'</script>"}, "/", "/logout")
        fase.ejecutar(ctx)
        self.assertFalse({r for _, r in self.pedidas()} & {"/salir", "/borrar?id=1", "/logout"})

    def test_un_fallo_en_el_propio_javascript(self):
        ctx = self.web({"/": "<a href=/sana>x</a><p id=p></p><script>p.innerHTML = decodeURIComponent(location.hash.slice(1))</script>",
                        "/sana": "<p id=p></p><script>p.textContent = decodeURIComponent(location.hash.slice(1) + location.search)</script>",
                        "/filtro": "<p id=p></p><script>p.innerHTML = new URLSearchParams(location.search).get('de')</script>"}, "/", "/sana", "/filtro?de=ana&n=1")
        fase.ejecutar(ctx)
        self.assertEqual({(h.tipo, h.confianza, urlsplit(h.url).path, h.parametro) for h in ctx.estado.hallazgos.values()}, {("xss-dom", "confirmada", "/", "#"), ("xss-dom", "confirmada", "/filtro", "de")})


@unittest.skipIf(FALTA, FALTA)
class CualesAbre(ConWeb):
    FLOJA = "<p id=p></p><script>p.innerHTML = decodeURIComponent(location.hash.slice(1))</script>"

    def test_primero_una_de_cada_codigo_distinto(self):
        """En una web grande no se abren todas: con el mismo código, una basta, y la que tiene otro no puede quedarse fuera."""
        iguales = {f"/{letra}": f"<p>{letra}</p><script>const pase = '{letra}{n}'; let n = {n}</script>" for n, letra in enumerate("abcdefghijklmnop")}
        sin_codigo = {f"/{letra}{letra}": f"<p>{letra}</p>" for letra in "abcdefghijklmnop"}
        ctx = self.web({"/": "".join(f"<a href={r}>x</a>" for r in [*iguales, *sin_codigo, "/una/bastante/mas/honda"]), "/una/bastante/mas/honda": self.FLOJA, **iguales, **sin_codigo})
        rastreo.ejecutar(ctx)
        with mock.patch.dict(fase.PAGINAS, normal=3):
            fase.ejecutar(ctx)
        self.assertEqual([(h.tipo, urlsplit(h.url).path) for h in ctx.estado.hallazgos.values() if h.tipo == "xss-dom"], [("xss-dom", "/una/bastante/mas/honda")])

    def test_tambien_las_de_dentro_de_una_cuenta(self):
        def solo_ana(cuerpo):
            return lambda p: (200, HTML, cuerpo.encode()) if p.cabeceras.get("Cookie") == "sid=a" else (401, HTML, b"Entra")
        ctx = self.web({"/yo": solo_ana("<h1>Hola, Ana Ruiz</h1><a href=/yo/a>A</a><a href=/yo/b>B</a><a href=/yo/ajustes>Ajustes</a>"), "/yo/ajustes": solo_ana(self.FLOJA), "/yo/a": solo_ana("a"), "/yo/b": solo_ana("b")})
        ctx.cuentas = [Cuenta(self.base + "/yo", pegado="sid=a")]
        with mock.patch.object(ciegas, "probar"), mock.patch.object(escondidos, "probar"), mock.patch.dict(cuentas.PAGINAS_ABIERTAS, normal=2):
            cuentas.ejecutar(ctx)
        h, = (h for h in ctx.estado.hallazgos.values() if h.tipo == "xss-dom")
        self.assertEqual(urlsplit(h.url).path, "/yo/ajustes")
        self.assertIn("con una cuenta", h.descripcion)


@unittest.skipIf(FALTA, FALTA)
class ConfirmarXSS(ConWeb):
    def probar(self, pagina, ruta="/b?q=hola", cabeceras=()):
        ctx = self.web({"/b": lambda p: (200, [*HTML, *cabeceras], pagina.replace("@", p.args.get("q", "")).encode())})
        vulns.probar(ctx, [Punto(self.base + ruta)])
        return [(h.titulo, h.confianza) for h in ctx.estado.hallazgos.values() if h.tipo == "xss-reflejado"], ctx

    def test_si_se_ejecuta_queda_confirmado(self):
        for pagina in ("<p>@</p>", "<input value=\"@\">", "<script>var x = 'hola'</script><textarea>@</textarea>"):
            (vistos, ctx) = self.probar(pagina)
            self.assertEqual(vistos, [("XSS reflejado", "confirmada")], pagina)
            [paso] = pasos(next(iter(ctx.estado.hallazgos.values())).reproducir)
            self.assertEqual(paso.que, "abre")
            self.assertIn("alert", paso.con)

    def test_si_lo_frena_la_politica_se_queda_en_probable(self):
        vistos, ctx = self.probar("<p>@</p>", cabeceras=[("Content-Security-Policy", "script-src 'none'")])
        self.assertEqual(vistos, [("Posible XSS reflejado", "probable")])
        self.assertIn("no se ejecutó", next(iter(ctx.estado.hallazgos.values())).evidencia)

    def test_sin_navegador_sigue_como_antes(self):
        with mock.patch.object(navegador, "falta", return_value="no hay"):
            vistos, _ = self.probar("<p>@</p>")
        self.assertEqual(vistos, [("Posible XSS reflejado", "probable")])


@unittest.skipIf(FALTA, FALTA)
class ConCuentas(ConWeb):
    def test_lo_que_pide_la_pagina_de_una_cuenta_se_prueba_con_la_otra(self):
        """En muchas webs el HTML va vacío: lo de cada cual lo trae el JavaScript de una dirección que no está escrita en ningún sitio."""
        nombres = {"sid=a": ("Ana Ruiz", 7), "sid=b": ("Bruno Gil", 8)}

        def yo(p):
            quien = nombres.get(p.cabeceras.get("Cookie") or "")
            return (200, HTML, f"<h1>Hola, {quien[0]}</h1><p id=x></p><script>fetch('/a' + 'pi/facturas/' + {quien[1]})</script>".encode()) if quien else (401, HTML, b"Entra")

        def factura(numero):
            datos = {7: {"de": "Ana Ruiz", "calle": "Atenea", "total": 120}, 8: {"de": "Bruno Gil", "calle": "Ares", "total": 77}}[numero]
            return lambda p: (200, [("Content-Type", "application/json")], json.dumps(datos).encode()) if p.cabeceras.get("Cookie") in nombres else (401, HTML, b"Entra")
        ctx = self.web({"/yo": yo, "/api/facturas/7": factura(7), "/api/facturas/8": factura(8)})
        ctx.cuentas = [Cuenta(self.base + "/yo", pegado=f"sid={q}") for q in "ab"]
        with mock.patch.object(ciegas, "probar"), mock.patch.object(escondidos, "probar"):
            cuentas.ejecutar(ctx)
        self.assertEqual({(h.tipo, urlsplit(h.url).path, h.confianza) for h in ctx.estado.hallazgos.values() if h.tipo.startswith("permisos")}, {("permisos-entre-cuentas", "/api/facturas/7", "confirmada")})


if __name__ == "__main__":
    unittest.main()
