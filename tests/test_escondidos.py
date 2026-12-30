import html
import random
import unittest
from unittest import mock
from urllib.parse import urlsplit

from ojodedios.analisis.firmas import SIN_FIRMA
from ojodedios.analisis.galletas import leer
from ojodedios.analisis.js import Secreto
from ojodedios.analisis.parametros import es_peligrosa
from ojodedios.fases import comun, escondidos
from ojodedios.firmas.parametros import NOMBRES
from ojodedios.informe.reporte import reporte
from ojodedios.modelo import cada_orden
from tests.laboratorio import ServidorHTTP
from tests.objetivo import contexto_de_web
from tests.test_firmas import jwt

HTML = ("Content-Type", "text/html; charset=utf-8")


def pagina(cuerpo, *cabeceras, estado=200):
    return estado, [HTML, *cabeceras], f"<html><body>{cuerpo}</body></html>".encode()


class ConWeb(unittest.TestCase):
    def mirar(self, responder, *rutas, antes=None, **opciones):
        self.web = self.enterContext(ServidorHTTP(responder))
        self.ctx = contexto_de_web(self, self.web.puerto, *rutas, **opciones)
        if antes:
            antes(self.ctx, f"http://127.0.0.1:{self.web.puerto}")
        self.resumen = escondidos.ejecutar(self.ctx)
        self.hallados = {(h.tipo, urlsplit(h.url).path, h.parametro): h for h in self.ctx.estado.hallazgos.values()}
        return self.hallados


class Parametros(ConWeb):
    def test_el_que_ensena_claves_es_grave_y_no_se_copian(self):
        def web(p):
            return pagina("DB_PASSWORD=rayo-y-trueno" if p.args.get("debug") == "1" else "Aún no has entrado.")
        h = self.mirar(web, "/perfil")[("parametro-escondido", "/perfil", "debug")]
        self.assertEqual((h.severidad, h.confianza), ("alta", "confirmada"))
        self.assertNotIn("rayo-y-trueno", f"{h.evidencia}{h.descripcion}")
        self.assertIn("/perfil?debug=1", h.reproducir)

    def test_el_que_ensena_errores_internos(self):
        def web(p):
            return pagina('Traceback (most recent call last):\n File "/srv/app.py", line 3' if "test" in p.args else "Hola")
        self.assertEqual(self.mirar(web, "/")[("parametro-escondido", "/", "test")].severidad, "media")

    def test_da_con_todos_aunque_esten_en_puntas_distintas(self):
        primero, ultimo = NOMBRES[0], NOMBRES[-1]
        def web(p):
            return pagina(f"Hola {'uno' if primero in p.args else ''} {'dos' if ultimo in p.args else ''}")
        hallados = self.mirar(web, "/x")
        self.assertEqual({c[2] for c in hallados}, {primero, ultimo})
        self.assertEqual({h.severidad for h in hallados.values()}, {"info"})

    def test_lo_hallado_se_prueba_despues_como_los_demas(self):
        self.mirar(lambda p: pagina("Otra cosa" if "lang" in p.args else "Hola"), "/x?a=b")
        self.assertTrue(any(u.endswith("/x?a=b&lang=1") for u in self.ctx.estado.urls))
        self.assertIn("lang", {p["nombre"] for p in self.ctx.estado.parametros.values()})

    def test_el_que_solo_se_repite_dentro_del_codigo(self):
        def web(p):
            return pagina(f'<input value="{html.escape(p.args.get("search", ""))}">' if p.ruta == "/x" else "Hola")
        self.assertEqual(set(self.mirar(web, "/x")), {("parametro-escondido", "/x", "search")})

    def test_una_pagina_que_repite_todo_lo_que_recibe_no_dice_nada(self):
        def web(p):
            return pagina("".join(f"<dt>{html.escape(k)}<dd>{html.escape(v)}" for k, v in p.args.items()))
        self.assertEqual(self.mirar(web, "/eco?ver=todo"), {})

    def test_una_que_cambia_sola_o_con_cualquier_cosa_tampoco(self):
        def web(p):
            if p.ruta == "/sola":
                return pagina(random.choice(("Oferta", "Novedad", "Último", "Regalo")))
            return pagina("Petición rara" if p.args else "Hola", estado=400 if p.args else 200)
        self.assertEqual(self.mirar(web, "/sola", "/estricta"), {})

    def test_si_no_admite_tantos_de_golpe_van_de_pocos_en_pocos(self):
        def web(p):
            return pagina("Demasiado largo", estado=414) if len(p.args) > 30 else pagina("Con debug" if "debug" in p.args else "Hola")
        self.assertIn(("parametro-escondido", "/", "debug"), self.mirar(web))

    def test_no_se_vuelve_a_probar_lo_que_ya_ensena_un_enlace(self):
        self.assertEqual(self.mirar(lambda p: pagina("Con id" if p.ruta == "/x" and p.args.get("id") == "1" else "Hola"), "/x?id=7"), {})

    def test_con_tope_y_avisando(self):
        with mock.patch.dict(escondidos.PAGINAS_POR_SITIO, normal=2):
            self.mirar(lambda p: pagina("Hola"), "/a", "/b", "/c", "/d")
        self.assertEqual(len({p.ruta for p in self.web.peticiones}), 2)
        self.assertRegex(" ".join(self.ctx.estado.notas), r"3 páginas.*--profundo")

    def test_ni_un_nombre_que_haga_algo(self):
        self.assertEqual([n for n in NOMBRES if es_peligrosa(f"http://a.test/x?{n}=1")], [])
        self.assertEqual(len(NOMBRES), len(set(NOMBRES)))
        self.assertGreater(len(NOMBRES), 200)


class Galletas(ConWeb):
    def de(self, *galletas):
        self.mirar(lambda p: pagina("Hola", *(("Set-Cookie", g) for g in galletas)))
        return {c[2]: h for c, h in self.hallados.items() if c[0] == "cookie-insegura"}

    def test_las_que_dicen_quien_eres_y_lo_que_les_falta(self):
        flojas = self.de("sid=8f2c; Path=/", f"visita={jwt('k9$Lw2!vQz7@pR4#xT8')}; HttpOnly", "PHPSESSID=abc; HttpOnly; SameSite=Lax", "rara=Zk3vQ9xTb7LmW2pRs8Yd; SameSite=Strict")
        self.assertEqual(set(flojas), {"sid", "visita", "rara"})
        self.assertRegex(flojas["sid"].evidencia, "HttpOnly.*SameSite")
        self.assertNotIn("HttpOnly", flojas["visita"].evidencia)
        self.assertEqual((flojas["sid"].severidad, urlsplit(flojas["sid"].url).path), ("baja", "/"))
        self.assertNotIn("Zk3vQ9xTb7LmW2pRs8Yd", str(flojas["rara"]))

    def test_las_de_gustos_y_las_que_un_script_tiene_que_leer(self):
        self.assertEqual(self.de("tema=oscuro", "lang=es", "_ga=GA1.2.123456789.1700000000", "cookieconsent=si", "XSRF-TOKEN=Zk3vQ9xTb7LmW2pRs8Yd; SameSite=Lax"), {})

    def test_al_borrar_una_no_se_avisa(self):
        self.assertEqual(self.de("session=; Max-Age=0", "sid=deleted; expires=Thu, 01 Jan 1970 00:00:00 GMT"), {})

    def test_se_leen_todas_las_partes(self):
        g = leer(["a=b=c; Path=/; Secure; HttpOnly; samesite=None", "sin-igual", "=x"])
        self.assertEqual([(x.nombre, x.valor, x.seguro, x.solo_http, x.mismo_sitio) for x in g], [("a", "b=c", True, True, "none")])


class ClavesTontas(ConWeb):
    def test_en_una_cookie_sin_mandar_nada_fabricado(self):
        h = self.mirar(lambda p: pagina("Hola", ("Set-Cookie", f"visita={jwt('secret')}; HttpOnly; SameSite=Lax")))[("firma-adivinable", "/", "visita")]
        self.assertEqual((h.severidad, h.confianza), ("critica", "confirmada"))
        self.assertIn("«secret»", h.evidencia)
        self.assertNotIn(jwt("secret"), str(h))
        self.assertEqual({p.cabeceras.get("Cookie") for p in self.web.peticiones}, {None})
        ver, comprobar = cada_orden(h.reproducir)
        self.assertTrue(ver.startswith("curl "))
        self.assertIn("-hmac secret", comprobar)
        for ingles, hueco in ((False, SIN_FIRMA), (True, "YOUR_TOKEN_WITHOUT_ITS_SIGNATURE")):
            texto = reporte(h, self.ctx.estado, ingles)
            self.assertIn(f"printf %s {hueco} |", texto)
            self.assertIn(f"`{hueco}`", texto)

    def test_en_los_que_ya_salieron_al_leer_la_web(self):
        def antes(ctx, base):
            comun.anotar_secreto(ctx, base, f"{base}/app.js", Secreto("JWT", jwt("changeme"), "baja"))
        self.assertIn("/app.js", {ruta for tipo, ruta, _ in self.mirar(lambda p: pagina("Hola"), antes=antes) if tipo == "firma-adivinable"})

    def test_tambien_prueba_el_nombre_del_programa(self):
        with mock.patch.object(escondidos, "_propias", return_value=["acme2026"]):
            self.assertIn(("firma-adivinable", "/", "s"), self.mirar(lambda p: pagina("Hola", ("Set-Cookie", f"s={jwt('acme2026')}; HttpOnly; SameSite=Lax"))))
        self.assertIn("acme-secret", escondidos._propias("www.acme.com"))
