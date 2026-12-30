"""Entrar con una cuenta, mirar lo que solo se ve dentro y comprobar si una cuenta llega a lo de otra."""

import io
import unittest
from unittest import mock
from urllib.parse import parse_qs

from ojodedios.examen.web import Tienda
from ojodedios.fases import ciegas, cuentas, escondidos, rastreo
from ojodedios.motor import Omitida
from ojodedios.red import Respuesta
from ojodedios.sesion import Cuenta, Sesion
from tests.laboratorio import ServidorHTTP
from tests.objetivo import contexto_de_web

HTML = [("Content-Type", "text/html")]


def respuesta(url, *galletas):
    return Respuesta("GET", url, 200, [("Set-Cookie", g) for g in galletas])


class Galletero(unittest.TestCase):
    def cookies(self, sesion, url):
        return sesion.cabeceras(url).get("Cookie", "")

    def test_cada_cookie_va_solo_adonde_la_mandaria_un_navegador(self):
        s = Sesion("A")
        s.aprender(respuesta("https://www.acme.com/entrar", "sid=1; Path=/; Secure", "comun=2; Domain=.acme.com", "mala=3; Domain=otra.com", "peor=4; Domain=com"))
        self.assertEqual(self.cookies(s, "https://www.acme.com/x"), "sid=1; comun=2")
        self.assertEqual(self.cookies(s, "https://api.acme.com/x"), "comun=2")
        self.assertEqual(self.cookies(s, "http://www.acme.com/x"), "comun=2")
        self.assertEqual(self.cookies(s, "https://noacme.com/x") + self.cookies(s, "https://otra.com/"), "")

    def test_se_renuevan_y_se_borran(self):
        s = Sesion("A")
        s.aprender(respuesta("https://a.com/", "sid=1", "tema=oscuro"))
        s.aprender(respuesta("https://a.com/x", "sid=2", "tema=; Max-Age=0"))
        self.assertEqual(self.cookies(s, "https://a.com/"), "sid=2")

    def test_lo_pegado_del_navegador(self):
        for pegado, cabecera, valor in (("sid=abc; x=1", "Cookie", "sid=abc; x=1"), ("Cookie: sid=abc", "Cookie", "sid=abc"), ("Authorization: Bearer ey.a.b", "Authorization", "Bearer ey.a.b"), ("Bearer ey.a.b", "Authorization", "Bearer ey.a.b")):
            s = Sesion.pegada("A", "https://a.com/entrar", pegado)
            self.assertEqual(s.cabeceras("https://a.com/x"), {cabecera: valor})
            self.assertEqual(s.cabeceras("https://b.com/x"), {})
        for malo in ("", "hola", "X: a\r\nY: b"):
            with self.assertRaises(ValueError):
                Sesion.pegada("A", "https://a.com/", malo)

    def test_no_se_ensena_al_imprimirla(self):
        self.assertNotIn("s3creta", repr(Cuenta("https://a.com", "ana", "s3creta")) + repr(Sesion.pegada("A", "https://a.com", "sid=s3creta")))


class ConTienda(unittest.TestCase):
    def setUp(self):
        self.tienda = self.enterContext(Tienda())
        self.ctx = contexto_de_web(self, self.tienda.puerto)
        rastreo.ejecutar(self.ctx)  # lo que ve cualquiera ya está visto: dentro solo se mira lo nuevo
        self.visitas = []
        for nombre, valor in (("ESPERA", 0.4), ("HILOS", 12)):
            self.enterContext(mock.patch.object(ciegas, nombre, valor))
        atender = self.tienda.responder
        self.tienda.responder = lambda v: (self.visitas.append((v.metodo, v.ruta)), atender(v))[1]

    def con(self, *quienes, **mas):
        self.ctx.cuentas = [Cuenta(f"{self.tienda.direccion}/entrar", *Tienda.CUENTAS[q], **mas) for q in quienes]
        self.ctx.opciones.cuentas = len(quienes)
        return cuentas.ejecutar(self.ctx)

    def tipos(self):
        return {(h.tipo, h.url.removeprefix(self.tienda.direccion).split("?")[0]) for h in self.ctx.estado.hallazgos.values() if h.severidad != "info"}


class Dentro(ConTienda):
    def test_encuentra_y_prueba_lo_que_solo_se_ve_dentro(self):
        resumen = self.con(0)
        self.assertIn(("xss-reflejado", "/cuenta/buscar"), self.tipos())
        self.assertIn(f"{self.tienda.direccion}/factura/1001", self.ctx.estado.urls)
        self.assertRegex(resumen, "1 cuenta")
        self.assertNotIn(("GET", "/salir"), self.visitas)
        self.assertTrue(any("segunda cuenta" in n for n in self.ctx.estado.notas))

    def test_una_cuenta_no_debe_llegar_a_lo_de_otra(self):
        self.con(0, 1)
        propios = {(t, r) for t, r in self.tipos() if t in ("permisos-entre-cuentas", "datos-expuestos")}
        self.assertEqual(propios, {("permisos-entre-cuentas", "/factura/1001")})
        h = next(h for h in self.ctx.estado.hallazgos.values() if h.tipo == "permisos-entre-cuentas")
        self.assertEqual((h.severidad, h.confianza), ("alta", "confirmada"))

    def test_una_cookie_de_la_portada_no_se_cuenta_otra_vez(self):
        escondidos.ejecutar(self.ctx)
        antes = {h.id for h in self.ctx.estado.hallazgos.values() if h.parametro == "visita"}
        self.assertEqual(len(antes), 2)  # sin proteger, y firmada con una clave que se adivina
        self.con(0)
        self.assertEqual({h.id for h in self.ctx.estado.hallazgos.values() if h.parametro == "visita"}, antes)

    def test_no_queda_escrito_nada_de_las_cuentas(self):
        self.con(0, 1)
        self.ctx.guardar()
        escrito = "".join(f.read_text(errors="replace") for f in self.ctx.carpeta.rglob("*") if f.is_file())
        self.assertNotIn("olimpo-", escrito)
        for sid in self.tienda.sesiones:
            self.assertNotIn(sid, escrito)
        self.assertIn("LA_DE_TU_CUENTA", "".join(h.reproducir for h in self.ctx.estado.hallazgos.values()))

    def test_una_clave_equivocada_se_intenta_una_sola_vez(self):
        self.ctx.cuentas = [Cuenta(f"{self.tienda.direccion}/entrar", "ana", "no-es-esta")]
        cuentas.ejecutar(self.ctx)
        self.assertEqual(self.visitas.count(("POST", "/entrar")), 1)
        self.assertTrue(any("no aceptó" in n for n in self.ctx.estado.notas), self.ctx.estado.notas)
        self.assertEqual(self.tipos(), set())

    def test_con_solo_la_direccion_del_sitio_busca_por_donde_se_entra(self):
        self.ctx.estado.formularios = [{"pagina": f"{self.tienda.direccion}/entrar", "accion": f"{self.tienda.direccion}/entrar", "metodo": "POST", "campos": [], "fichero": False, "clave": True, "botones": ""}]
        self.ctx.cuentas = [Cuenta(self.tienda.direccion, *Tienda.CUENTAS[0])]
        cuentas.ejecutar(self.ctx)
        self.assertIn(f"{self.tienda.direccion}/factura/1001", self.ctx.estado.urls)

    def test_una_cookie_copiada_del_navegador(self):
        self.tienda.sesiones["f" * 32] = "ana"
        self.ctx.cuentas = [Cuenta(self.tienda.direccion + "/cuenta", pegado=f"sid={'f' * 32}")]
        cuentas.ejecutar(self.ctx)
        self.assertIn(f"{self.tienda.direccion}/factura/1001", self.ctx.estado.urls)
        self.assertNotIn(("POST", "/entrar"), self.visitas)

    def test_sin_cuentas_no_hace_nada_y_al_continuar_las_pide(self):
        self.assertIn("sin cuentas", cuentas.ejecutar(self.ctx))
        self.assertEqual(self.visitas, [])
        self.ctx.opciones.cuentas = 1
        with self.assertRaisesRegex(Omitida, "no se guardan"):
            cuentas.ejecutar(self.ctx)

    def test_fuera_del_alcance_no_se_manda_ninguna_clave(self):
        with ServidorHTTP(lambda p: (200, HTML, b"<form method=post><input name=u><input type=password name=p></form>")) as ajeno:
            self.ctx.cuentas = [Cuenta(f"http://127.0.0.1:{ajeno.puerto}/entrar", "ana", "x")]
            cuentas.ejecutar(self.ctx)
            self.assertEqual(ajeno.peticiones, [])
        self.assertTrue(any("alcance" in n for n in self.ctx.estado.notas))


class Permisos(unittest.TestCase):
    """Qué se da por fallo cuando una cuenta abre lo que el sitio solo le enseña a la otra."""
    NOMBRES = {"a": "Ana Ruiz", "b": "Bruno Gil"}

    def mirar(self, paginas, solo_una=False):
        """`paginas`: ruta → función de quién la abre («a», «b» o nadie) que da el estado y el texto."""
        def responder(p):
            quien = {"sid=a": "a", "sid=b": "b"}.get(p.cabeceras.get("Cookie") or "", "")
            estado, texto = paginas.get(p.ruta, lambda _: (404, "<p>No existe</p>"))(quien)
            return estado, HTML if texto.startswith("<") else [("Content-Type", "application/json")], texto.encode()
        with ServidorHTTP(responder) as s:
            ctx = contexto_de_web(self, s.puerto)
            ctx.cuentas = [Cuenta(f"http://127.0.0.1:{s.puerto}/yo", pegado=f"sid={q}") for q in ("a" if solo_una else "ab")]
            with mock.patch.object(ciegas, "probar"), mock.patch.object(escondidos, "probar"):
                cuentas.ejecutar(ctx)
        return sorted((h.tipo, h.url.partition(str(s.puerto))[2], h.severidad, h.confianza) for h in ctx.estado.hallazgos.values() if h.tipo in ("permisos-entre-cuentas", "datos-expuestos"))

    def yo(self, a="", b=""):
        """La página de cada cuenta, con sus propios enlaces."""
        return lambda q: (200, f"<h1>Hola, {self.NOMBRES[q]}</h1><p>Estas son tus cosas</p>{dict(a=a, b=b)[q]}") if q else (401, "<p>Entra</p>")

    @staticmethod
    def con_menu(texto, de="ab"):
        return lambda q: (200, f"<nav>{Permisos.NOMBRES[q]}</nav>{texto}") if q and q in de else (403, "<p>No puedes</p>")

    def test_lo_de_otra_persona(self):
        self.assertEqual(self.mirar({"/yo": self.yo("<a href=/nota/7>una</a>"), "/nota/7": self.con_menu("<p>Nota privada para Ana Ruiz: vacaciones en Delfos</p>")}), [("permisos-entre-cuentas", "/nota/7", "alta", "confirmada")])

    def test_tambien_al_reves(self):
        self.assertEqual(self.mirar({"/yo": self.yo("", "<a href=/nota/8>una</a>"), "/nota/8": self.con_menu("<p>Nota privada para Bruno Gil: vacaciones en Delfos</p>")}), [("permisos-entre-cuentas", "/nota/8", "alta", "confirmada")])

    def test_sin_nombre_a_la_vista_es_solo_una_sospecha(self):
        paginas = {"/yo": self.yo("<a href=/nota/7>una</a>", "<a href=/nota/8>una</a>"), "/nota/7": self.con_menu("<p>vacaciones en Delfos, 45,90 dracmas</p>"), "/nota/8": self.con_menu("<p>cena en Tebas, 12,30 dracmas</p>")}
        self.assertEqual({t[2:] for t in self.mirar(paginas)}, {("media", "revisar")})

    def test_una_pagina_de_administracion(self):
        self.assertEqual(self.mirar({"/yo": self.yo("<a href=/admin/usuarios>gestión</a>"), "/admin/usuarios": self.con_menu("<p>Alta y baja de cuentas del Olimpo</p>")}), [("permisos-entre-cuentas", "/admin/usuarios", "alta", "probable")])

    def test_lo_que_esta_bien_no_se_da_por_fallo(self):
        sanas = {
            "se niega": self.con_menu("<p>Ana Ruiz: vacaciones</p>", "a"),
            "se niega con un 200": lambda q: (200, "<p>Ana Ruiz: vacaciones en Delfos</p>" if q == "a" else "<p>Esto no es tuyo, pide permiso</p>"),
            "a cada cual lo suyo": lambda q: (200, f"<p>Resumen de {Permisos.NOMBRES[q]}</p>") if q else (401, "<p>Entra</p>"),
            "es para cualquiera": lambda q: (200, "<p>Lanza de bronce, 20 dracmas</p>"),
            "vale cualquier número": self.con_menu("<p>Elige una opción del menú</p>"),
        }
        for nombre, pagina in sanas.items():
            with self.subTest(nombre):
                paginas = {"/yo": self.yo("<a href=/cosa/7>una</a>"), "/cosa/7": pagina}
                if nombre == "vale cualquier número":
                    paginas["/cosa/987654321"] = pagina
                self.assertEqual(self.mirar(paginas), [])

    def test_sin_entrar_tambien_se_ve(self):
        abierta = {"/yo": self.yo("<a href=/ficha/7>una</a>"), "/ficha/7": lambda _: (200, '{"nombre": "Ana Ruiz", "correo": "ana@olimpo.example", "dni": "12345678Z"}')}
        for solo_una in (False, True):
            self.assertEqual(self.mirar(abierta, solo_una), [("datos-expuestos", "/ficha/7", "alta", "confirmada")])

    def test_un_perfil_publico_no_es_un_fallo_seguro(self):
        publico = {"/yo": self.yo("<a href=/u/7>tu perfil</a>"), "/u/7": lambda _: (200, "<p>Ana Ruiz colecciona lanzas</p>")}
        self.assertEqual([t[2:] for t in self.mirar(publico)], [("baja", "revisar")])
        self.assertEqual(self.mirar(publico, solo_una=True), [])


class Formularios(unittest.TestCase):
    """Los de otras webs: cada una llama a sus campos como quiere."""

    def entrar(self, formulario, tras=b"<p>Hola, ana</p>", **mas):
        enviado = []

        def responder(p):
            if p.metodo == "POST":
                enviado.append(parse_qs(p.cuerpo.decode(), keep_blank_values=True))
                return 200, [*HTML, ("Set-Cookie", "sid=dentro")], tras
            return 200, HTML, formulario if "sid=dentro" not in (p.cabeceras.get("Cookie") or "") else b"<p>Hola, ana</p>"
        with ServidorHTTP(responder) as s:
            ctx = contexto_de_web(self, s.puerto)
            sesion = cuentas.entrar(ctx, Cuenta(f"http://127.0.0.1:{s.puerto}/", "ana", "clave", **mas), "A")
        return enviado, sesion, ctx.estado.notas

    def test_rellena_el_usuario_la_clave_y_lo_oculto(self):
        enviado, sesion, _ = self.entrar(b"<form method=post><input type=hidden name=t value='a b'><input name=q type=search><input name=user_login><input type=password name=pwd><input type=checkbox name=rec checked value=si><select name=idioma><option value=es selected>x</select><button name=ir value=ya>Entrar</button></form>")
        self.assertIsNotNone(sesion)
        self.assertEqual({k: v[0] for k, v in enviado[0].items() if k in ("t", "user_login", "pwd")}, {"t": "a b", "user_login": "ana", "pwd": "clave"})

    def test_el_de_registrarse_no_vale(self):
        enviado, sesion, notas = self.entrar(b"<form method=post><input name=u><input type=password name=p><input type=password name=p2></form>")
        self.assertEqual((enviado, sesion), ([], None))
        self.assertTrue(any("cookie" in n for n in notas))

    def test_si_pide_un_segundo_paso_lo_dice(self):
        _, sesion, notas = self.entrar(b"<form method=post><input name=u><input type=password name=p></form>", b"<form method=post><input name=otp_code></form>")
        self.assertIsNone(sesion)
        self.assertTrue(any("segundo paso" in n for n in notas))


class EnLaTerminal(unittest.TestCase):
    def test_pide_la_clave_sin_que_vaya_en_la_orden(self):
        from ojodedios.cli import _pedir_cuentas
        with mock.patch("sys.stdin", io.StringIO("ana\nolimpo\n\nsid=abc\n")):
            unas = _pedir_cuentas(["https://a.com/entrar", "https://a.com"])
        self.assertEqual([(c.sitio, c.usuario, c.clave, c.pegado) for c in unas], [("https://a.com/entrar", "ana", "olimpo", ""), ("https://a.com", "", "", "sid=abc")])


if __name__ == "__main__":
    unittest.main()
