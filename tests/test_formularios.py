import html
import re
import unittest
from unittest import mock
from urllib.parse import parse_qsl, urlsplit

from ojodedios.analisis.html import leer_pagina
from ojodedios.analisis.puntos import de_formulario, se_puede_enviar
from ojodedios.fases import envios, vulns
from ojodedios.modelo import orden_curl
from tests.laboratorio import ServidorHTTP
from tests.objetivo import contexto_de_web

HTML = ("Content-Type", "text/html; charset=utf-8")


def pagina(cuerpo, *cabeceras, estado=200):
    return estado, [HTML, *cabeceras], f"<html><body>{cuerpo}</body></html>".encode()


def formulario(campos, atributos="method=post", url="https://ojo.test/contacto"):
    return leer_pagina(f"<form {atributos}>{campos}</form>", url).formularios[0]


class CualesSeEnvian(unittest.TestCase):
    def test_los_de_escribir_algo(self):
        for campos, atributos in (("<input name=nombre><textarea name=mensaje></textarea><button>Enviar</button>", "method=post"), ("<input name=q><button>Buscar</button>", "method=post action=/buscar"),
                                  ("<input name=comment><input type=submit value='Post comment'>", "method=post action=/comments")):
            self.assertTrue(se_puede_enviar(formulario(campos, atributos)), campos)

    def test_nunca_los_que_hacen_algo_serio(self):
        malos = (("<input name=u><input name=p type=password>", ""), ("<input name=f type=file>", ""), ("<input name=x>", "action=/checkout"), ("<input name=x>", "action=/cuenta/borrar"),
                 ("<input name=x><button>Pagar ahora</button>", ""), ("<input name=x><button>Eliminar mi cuenta</button>", ""), ("<input name=x><input type=submit value='Darse de baja'>", ""), ("<input name=tarjeta>", ""),
                 ("<input name=card_number>", ""), ("<input name=cvv>", ""), ("<input name=iban>", ""), ("<input name=x><button>Cambiar correo</button>", ""), ("<input name=x>", "action=/settings/email"),
                 ("<button name=a>Cerrar sesión</button>", ""), ("<input name=x>", "action=/logout"), ("<input name=correo><button>Invitar</button>", ""), ("<input name=amount><button>Transfer</button>", ""),
                 ("<input name=x>", "action=/api/users/delete"), ("<input name=x><button>Comprar</button>", ""), ("<input name=x>", "action=/admin/restart"), ("<input name=x><button>Reset</button>", ""))
        for campos, atributos in malos:
            self.assertFalse(se_puede_enviar(formulario(campos, f"method=post {atributos}")), (campos, atributos))

    def test_rellena_por_el_nombre_lo_que_el_tipo_no_dice(self):
        p = de_formulario(formulario("<input name=correo><input name=telefono><input name=web><input name=nombre>"))
        self.assertEqual(dict(p.parametros), {"correo": "ojo@ojo.example", "telefono": "600000000", "web": "https://ojo.example/", "nombre": "ojo"})


class ConWeb(unittest.TestCase):
    def mirar(self, responder, *paginas, formularios=True, **opciones):
        self.web = self.enterContext(ServidorHTTP(responder))
        base = f"http://127.0.0.1:{self.web.puerto}"
        self.ctx = contexto_de_web(self, self.web.puerto, *paginas, formularios=formularios, **opciones)
        for ruta in paginas:
            r = self.ctx.pedir(base + ruta)
            self.ctx.estado.formularios += leer_pagina(r.texto, r.url).formularios
        self.web.peticiones.clear()
        vulns.ejecutar(self.ctx)
        self.hallados = {(h.tipo, urlsplit(h.url).path, h.parametro): h for h in self.ctx.estado.hallazgos.values()}
        self.enviados = [p for p in self.web.peticiones if p.metodo == "POST"]
        return self.hallados


CONTACTO = "<form method=post><input name=nombre><textarea name=mensaje></textarea><button>Enviar</button></form>"


def datos(p):
    return dict(parse_qsl(p.cuerpo.decode(), keep_blank_values=True))


class Envios(ConWeb):
    def contacto(self, p):
        return pagina(f"Gracias, {datos(p).get('nombre', '')}" if p.metodo == "POST" else CONTACTO)

    def test_sin_pedirlo_no_sale_ni_uno_y_se_dice(self):
        self.mirar(self.contacto, "/contacto", formularios=False)
        self.assertEqual(self.enviados, [])
        self.assertRegex(" ".join(self.ctx.estado.notas), r"1 formulario.*--formularios")

    def test_xss_en_lo_que_contesta(self):
        h = self.mirar(self.contacto, "/contacto")[("xss-reflejado", "/contacto", "nombre")]
        self.assertIn("--data-raw", h.reproducir)
        self.assertNotIn(("xss-reflejado", "/contacto", "mensaje"), self.hallados)

    def test_los_serios_no_se_envian_aunque_se_pida(self):
        self.mirar(lambda p: pagina("<form method=post action=/pagar><input name=nombre></form>"), "/caja")
        self.assertEqual(self.enviados, [])
        self.assertRegex(" ".join(self.ctx.estado.notas), r"1 formulario.*a mano")

    def test_con_tope_por_formulario(self):
        with mock.patch.dict(envios.TOPE, normal=5):
            self.mirar(self.contacto, "/contacto")
        self.assertEqual(len(self.enviados), 5)
        self.assertRegex(" ".join(self.ctx.estado.notas), "5 envíos")

    def test_la_ficha_oculta_se_renueva_en_cada_envio_con_su_cookie(self):
        fichas = []
        def web(p):
            if p.metodo == "POST":
                d = datos(p)
                bien = d.get("ficha") == fichas[-1] and p.cabeceras.get("Cookie") == f"g={fichas[-1]}"
                return pagina(f"Gracias, {d['nombre']}" if bien else "Caducado", estado=200 if bien else 403)
            fichas.append(f"f{len(fichas)}")
            return pagina(f"<form method=post><input type=hidden name=ficha value={fichas[-1]}><input name=nombre></form>", ("Set-Cookie", f"g={fichas[-1]}; Path=/"))
        with mock.patch.object(envios, "_A_LA_VEZ", 1):
            self.assertIn(("xss-reflejado", "/contacto", "nombre"), self.mirar(web, "/contacto"))

    def test_queda_apuntado_lo_que_se_deja(self):
        self.mirar(self.contacto, "/contacto")
        dejado = self.ctx.estado.dejado
        self.assertEqual([urlsplit(d["pagina"]).path for d in dejado], ["/contacto"])
        self.assertEqual(dejado[0]["envios"], len(self.enviados))
        self.assertTrue(any("ojo" in t for t in dejado[0]["textos"]))


class Guardado(ConWeb):
    def libro(self, limpiar=lambda t: t, donde="/opiniones"):
        guardado = []
        def web(p):
            if p.metodo == "POST":
                guardado.append(datos(p).get("texto", ""))
                return pagina("Recibida")
            lista = "".join(f"<li>{limpiar(t)}" for t in guardado) if p.ruta == donde else ""
            return pagina(f"{lista}<form method=post action=/opiniones><textarea name=texto></textarea><input name=autor><button>Opinar</button></form>" if p.ruta == "/opiniones" else lista or "Hola")
        return web

    def test_lo_que_se_queda_guardado_sin_escapar(self):
        h = self.mirar(self.libro(), "/opiniones")[("xss-almacenado", "/opiniones", "texto")]
        self.assertEqual((h.severidad, h.confianza), ("alta", "probable"))
        self.assertTrue(h.reproducir.endswith(f"/opiniones; {orden_curl(h.url)}"), h.reproducir)  # primero se envía y después se mira
        self.assertNotRegex("".join(d["texto"] for d in map(datos, self.enviados)), r"(?i)<script|onerror|javascript:")

    def test_tambien_si_sale_en_otra_pagina(self):
        self.assertIn(("xss-almacenado", "/portada", "texto"), self.mirar(self.libro(donde="/portada"), "/opiniones", "/portada"))

    def test_si_lo_escapa_o_lo_limpia_no_hay_fallo(self):
        for limpiar in (html.escape, lambda t: re.sub(r"<[^>]*>", "", t)):
            self.assertNotIn("xss-almacenado", {t for t, *_ in self.mirar(self.libro(limpiar), "/opiniones")})
