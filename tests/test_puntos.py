import unittest

from ojodedios.analisis.html import leer_pagina
from ojodedios.analisis.parametros import rellenar
from ojodedios.analisis.puntos import Punto, de_formulario, de_rutas

PAGINA = "https://ojo.test/tienda/"


def formulario(campos, atributos=""):
    return leer_pagina(f"<form {atributos}>{campos}</form>", PAGINA).formularios[0]


class Puntos(unittest.TestCase):
    def test_cambia_un_parametro_del_enlace_y_deja_los_demas_como_estaban(self):
        p = Punto("https://ojo.test/a?x=1&y=%20z&x=2")
        self.assertEqual(p.con("y", "%0d").url, "https://ojo.test/a?x=1&y=%0d&x=2")
        self.assertEqual(p.con("x", "9").url, "https://ojo.test/a?x=9&y=%20z&x=9")
        self.assertEqual(p.parametros, [("x", "1"), ("y", " z"), ("x", "2")])

    def test_en_un_envio_lo_que_cambia_es_el_cuerpo(self):
        p = Punto("https://ojo.test/a?fijo=1", "nombre=ojo&texto=hola+t%C3%BA")
        cambiado = p.con("texto", "%27")
        self.assertEqual((cambiado.url, cambiado.cuerpo, cambiado.metodo), (p.url, "nombre=ojo&texto=%27", "POST"))
        self.assertEqual(p.parametros, [("nombre", "ojo"), ("texto", "hola tú")])
        self.assertIn("--data-raw", cambiado.curl())

    def test_se_puede_anadir_un_parametro_que_no_estaba(self):
        self.assertEqual(Punto("https://ojo.test/a").con("debug", "1").url, "https://ojo.test/a?debug=1")
        self.assertEqual(Punto("https://ojo.test/a?x=1").con("debug", "1").url, "https://ojo.test/a?x=1&debug=1")
        self.assertEqual(Punto("https://ojo.test/a", "x=1").con("debug", "1").cuerpo, "x=1&debug=1")


class EnLaRuta(unittest.TestCase):
    def test_un_trozo_de_la_ruta_es_un_parametro_mas(self):
        p = Punto("https://ojo.test/libros/la%20iliada/notas?x=1", trozo=2)
        self.assertEqual((p.parametros, p.metodo), ([("/libros/{aquí}/notas", "la iliada")], "GET"))
        self.assertEqual(p.con("/libros/{aquí}/notas", "8%27").url, "https://ojo.test/libros/8%27/notas?x=1")

    def test_los_demas_numeros_no_cambian_como_se_llama(self):
        nombres = {Punto(f"https://ojo.test/libros/{n}/notas/{m}", trozo=4).parametros[0][0] for n, m in ((7, 1), (8, 2))}
        self.assertEqual(nombres, {"/libros/{n}/notas/{aquí}"})

    def elegidos(self, *rutas):
        return [(p.url.removeprefix("https://ojo.test"), p.trozo) for p in de_rutas(f"https://ojo.test{r}" for r in rutas)]

    def test_se_prueban_los_numeros_y_los_identificadores_una_vez_por_forma(self):
        self.assertEqual(self.elegidos("/libro/9", "/libro/3", "/libro/3/notas/5", "/u/0b7e3c1a-1111-4222-8333-444455556666", "/fija/pagina"),
                         [("/libro/3", 2), ("/libro/3/notas/5", 2), ("/libro/3/notas/5", 4), ("/u/0b7e3c1a-1111-4222-8333-444455556666", 2)])

    def test_un_nombre_solo_cuenta_si_tiene_hermanas(self):
        self.assertEqual(self.elegidos("/dioses/zeus", "/dioses/hades", "/dioses/atenea", "/dioses/ares", "/ayuda/pagos", "/ayuda/envios", "/uno", "/dos", "/tres", "/cuatro"), [("/dioses/ares", 2)])

    def test_ni_ficheros_ni_huecos_ni_lo_que_cambia_cosas(self):
        self.assertEqual(self.elegidos("/fotos/3.png", "/borrar/3", "/delete/3", "/api/{id}/7", "/js/12/app.css"), [])


class Huecos(unittest.TestCase):
    def test_pone_un_uno_donde_el_codigo_pondria_un_dato(self):
        for con_hueco, entera in (("/api/pedidos/${id}", "/api/pedidos/1"), ("/api/{usuario}/fotos?n=${n}", "/api/1/fotos?n=1"), ("/v1/clientes/:id/notas", "/v1/clientes/1/notas"), ("/api/pedidos/$%7Bp.id%7D", "/api/pedidos/1")):
            self.assertEqual(rellenar(f"https://ojo.test{con_hueco}"), f"https://ojo.test{entera}")

    def test_si_falta_el_principio_no_se_puede_saber_adonde_va(self):
        for url in ("https://ojo.test/${base}/pedidos", "https://ojo.test/:donde/x", "https://ojo.test/sin/hueco"):
            self.assertEqual(rellenar(url), "")


class DeFormulario(unittest.TestCase):
    def test_un_buscador_es_como_un_enlace(self):
        p = de_formulario(formulario('<input name=q><select name=en><option value=todo>Todo<option value=libros selected>Libros</select><input type=hidden name=idioma value="es ES"><button name=ir value=si>Ir</button>',
                                     'action="/buscar?se=pierde"'))
        self.assertEqual(p, Punto("https://ojo.test/buscar?q=ojo&en=libros&idioma=es+ES&ir=si"))

    def test_rellena_cada_campo_con_algo_que_el_sitio_acepte(self):
        p = de_formulario(formulario('<input name=n type=number min=5><input name=c type=email><input name=d type=date><input name=t value=ya><textarea name=x></textarea>'))
        self.assertEqual(p.parametros, [("n", "5"), ("c", "ojo@ojo.example"), ("d", "2026-01-01"), ("t", "ya"), ("x", "ojo")])

    def test_de_varias_opciones_excluyentes_manda_una_y_de_las_casillas_todas(self):
        p = de_formulario(formulario('<input type=radio name=r value=1><input type=radio name=r value=2 checked><input type=checkbox name=c value=a><input type=checkbox name=c value=b>'))
        self.assertEqual(p.parametros, [("r", "1"), ("c", "a"), ("c", "b")])

    def test_la_opcion_sin_valor_vale_su_texto(self):
        self.assertEqual(de_formulario(formulario("<select name=s><option>Uno</option><option>Dos</option></select>")).parametros, [("s", "Uno")])

    def test_lo_que_se_envia_lleva_los_datos_en_el_cuerpo(self):
        p = de_formulario(formulario("<input name=nombre>", 'method=post action="/hola?a=1"'))
        self.assertEqual((p.url, p.cuerpo, p.pagina, p.de_texto), ("https://ojo.test/hola?a=1", "nombre=ojo", PAGINA, ("nombre",)))

    def test_no_hay_punto_sin_campos_ni_con_ficheros(self):
        self.assertIsNone(de_formulario(formulario("<button>Ir</button>")))
        self.assertIsNone(de_formulario(formulario("<input name=foto type=file>", "method=post")))
