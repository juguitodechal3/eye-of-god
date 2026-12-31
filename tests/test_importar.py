"""Leer lo que ya dice un esquema OpenAPI o una colección de Postman, sin romper direcciones ni caerse con ficheros raros."""

import copy
import json
import time
import unittest

from ojodedios.importar import desde_openapi, desde_postman, importar_fichero
from tests.laboratorio import carpeta_temporal
from tests.test_cli import ojo

API = "https://api.acme.test/v1"
OPENAPI = {
    "openapi": "3.0.0", "servers": [{"url": "https://{zona}.acme.test/{version}", "variables": {"zona": {"default": "eu"}, "version": {"default": "v2", "enum": ["v1", "v2"]}}}],
    "components": {
        "parameters": {"Pagina": {"name": "pagina", "in": "query"}},
        "requestBodies": {"Alta": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Cliente"}}}}},
        "schemas": {"Persona": {"properties": {"nombre": {}, "correo": {}}}, "Cliente": {"allOf": [{"$ref": "#/components/schemas/Persona"}, {"properties": {"rol": {}}}]}}},
    "paths": {"/clientes": {
        "parameters": [{"$ref": "#/components/parameters/Pagina"}],
        "get": {"parameters": [{"name": "orden", "in": "query"}]}, "post": {"requestBody": {"$ref": "#/components/requestBodies/Alta"}}}}}
POSTMAN = {
    "info": {"schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"}, "variable": [{"key": "sitio", "value": "https://{{zona}}.acme.test"}, {"key": "zona", "value": "eu"}],
    "item": [{"name": "Clientes", "variable": [{"key": "version", "value": "v2"}], "item": [
        {"request": {"method": "PUT", "url": {"raw": "{{sitio}}/{{version}}/clientes/:id?pagina=1", "query": [{"key": "pagina", "value": "1"}], "variable": [{"key": "id", "value": "7"}]},
                     "body": {"mode": "raw", "raw": '{"nombre": "Ana", "rol": 1}'}}}]},
        {"request": {"method": "POST", "url": "{{sitio}}/entrar", "body": {"mode": "urlencoded", "urlencoded": [{"key": "usuario"}, {"key": "clave"}]}}}]}


def openapi(**mas):
    return [(r.metodo, r.url, r.parametros) for r in desde_openapi({"openapi": "3.0.0", "servers": [{"url": API}]} | mas).rutas]


def postman(url, **mas):
    """La dirección que sale de una petición, o None."""
    rutas = desde_postman({"item": [{"request": {"url": url}}]} | mas).rutas
    return rutas[0].url if rutas else None


class DeOpenAPI(unittest.TestCase):
    def test_lo_que_se_envia_dentro_tambien_son_parametros(self):
        e = desde_openapi(OPENAPI)
        self.assertEqual(e.hosts, ("eu.acme.test",))
        self.assertEqual([(r.metodo, r.url, r.parametros) for r in e.rutas], [
            ("GET", "https://eu.acme.test/v2/clientes", ("pagina", "orden")), ("POST", "https://eu.acme.test/v2/clientes", ("pagina", "nombre", "correo", "rol"))])

    def test_el_servidor_puede_ser_solo_una_ruta_o_tener_huecos_sin_valor(self):
        for servidor, base, hosts in (("/api/v3", "https://objetivo.invalid/api/v3", ()), ("/", "https://objetivo.invalid", ()), ("https://{cliente}.acme.test/v1/", "https://{cliente}.acme.test/v1", ()),
                                      ("https://API.acme.test:8443", "https://API.acme.test:8443", ("api.acme.test",)), ("//api.acme.test/v1", "https://api.acme.test/v1", ("api.acme.test",))):
            with self.subTest(servidor):
                e = desde_openapi({"openapi": "3.0.0", "servers": [{"url": servidor}], "paths": {"/x/{id}": {"get": {}}}})
                self.assertEqual((e.rutas[0].url, e.hosts), (f"{base}/x/{{id}}", hosts))

    def test_cada_ruta_puede_tener_su_servidor(self):
        suyo = [{"url": "https://ficheros.acme.test"}]
        datos = {"/subir": {"servers": suyo, "post": {}}, "/otra": {"get": {"servers": suyo}, "put": {}}}
        self.assertEqual([u for _, u, _ in openapi(paths=datos)], ["https://ficheros.acme.test/subir", "https://ficheros.acme.test/otra", f"{API}/otra"])
        self.assertEqual(desde_openapi({"openapi": "3.0.0", "servers": [{"url": API}], "paths": datos}).hosts, ("api.acme.test", "ficheros.acme.test"))

    def test_una_ruta_con_dos_puntos_no_se_rompe(self):
        self.assertEqual(openapi(paths={"/clientes:buscar": {"get": {}}}), [("GET", f"{API}/clientes:buscar", ())])

    def test_swagger_2(self):
        datos = {"swagger": "2.0", "host": "api.acme.test", "basePath": "/v1", "schemes": ["http", "https"], "definitions": {"Alta": {"properties": {"nombre": {}}}}, "paths": {
            "/a": {"post": {"parameters": [{"name": "body", "in": "body", "schema": {"$ref": "#/definitions/Alta"}}, {"name": "foto", "in": "formData"}]}}, "/b": {"post": {"parameters": [
                {"in": "body", "name": "lista", "schema": {"type": "array", "items": {"$ref": "#/definitions/Alta"}}}]}}}}
        self.assertEqual([(r.url, r.parametros) for r in desde_openapi(datos).rutas], [(f"{API}/a", ("nombre", "foto")), (f"{API}/b", ("nombre",))])
        self.assertEqual(desde_openapi(datos | {"schemes": ["http"]}).rutas[0].url, "http://api.acme.test/v1/a")

    def test_los_esquemas_que_se_contienen_a_si_mismos_no_lo_cuelgan(self):
        nudo = {"allOf": [{"$ref": "#/components/schemas/Nudo"}] * 60, "properties": {"hijo": {"$ref": "#/components/schemas/Nudo"}}}
        desde = time.monotonic()
        rutas = openapi(components={"schemas": {"Nudo": nudo, "Eco": {"$ref": "#/components/schemas/Eco"}}}, paths={
            "/x": {"post": {"requestBody": {"content": {"a/b": {"schema": {"$ref": "#/components/schemas/Nudo"}}, "c/d": {"schema": {"$ref": "#/components/schemas/Eco"}}}}}}})
        self.assertEqual(rutas, [("POST", f"{API}/x", ("hijo",))])
        self.assertLess(time.monotonic() - desde, 1)


class DePostman(unittest.TestCase):
    def test_pone_el_valor_de_las_variables_y_lee_lo_que_se_envia(self):
        e = desde_postman(POSTMAN)
        self.assertEqual(e.hosts, ("eu.acme.test",))
        self.assertEqual([(r.metodo, r.url, r.parametros) for r in e.rutas], [
            ("PUT", "https://eu.acme.test/v2/clientes/{id}?pagina=1", ("id", "pagina", "nombre", "rol")), ("POST", "https://eu.acme.test/entrar", ("usuario", "clave"))])

    def test_una_variable_sin_valor_no_rompe_la_direccion(self):
        for escrita, sale in (
                ("https://api.acme.test/clientes/{{id}}/pedidos", "https://api.acme.test/clientes/{id}/pedidos"), ("{{sitio}}/clientes", "https://objetivo.invalid/clientes"),
                ("{{sitio}}", "https://objetivo.invalid"), ("{{sitio}}{{ruta}}", "https://objetivo.invalid{ruta}"), ("https://{{host}}/x", "https://objetivo.invalid/x"),
                ("{{protocolo}}://{{host}}:{{puerto}}/x", "https://objetivo.invalid:{puerto}/x"), ("{{host}}:8080/x", "https://objetivo.invalid:8080/x"),
                ("https://{{cliente}}.acme.test/x", "https://{cliente}.acme.test/x"), ("api.acme.test/x?a={{$guid}}", "http://api.acme.test/x?a={guid}"), ("/x", "https://objetivo.invalid/x"),
                ("wss://api.acme.test/x", None), ("", None), ("{{" * 5000, "http://" + "{" * 492 + "…")):
            with self.subTest(escrita[:60]):
                self.assertEqual(postman(escrita), sale)
        self.assertEqual(desde_postman({"item": [{"request": {"url": "https://{{cliente}}.acme.test/x"}}, {"request": {"url": "{{sitio}}/x"}}]}).hosts, ())

    def test_lo_que_vale_una_variable_no_se_ensena_en_los_parametros(self):
        """Ahí es donde van las claves. En la ruta hace falta para saber adónde va."""
        variables = [{"key": "clave", "value": "s3creto"}, {"key": "v", "value": "v2"}]
        self.assertEqual(postman("https://api.acme.test/{{v}}/x?key={{clave}}", variable=variables), "https://api.acme.test/v2/x?key={clave}")

    def test_la_direccion_puede_venir_en_trozos_o_suelta(self):
        self.assertEqual(postman({"protocol": "https", "host": ["api", "acme", "test"], "port": "8443", "path": ["v1", ":id"], "query": [{"key": "a", "value": "1"}]}), "https://api.acme.test:8443/v1/{id}")
        self.assertEqual(postman({"host": "{{sitio}}", "path": "v1/x"}), "https://objetivo.invalid/v1/x")
        r = desde_postman({"item": [{"request": f"{API}/x?b=2&a="}]}).rutas[0]
        self.assertEqual((r.metodo, r.url, r.parametros), ("GET", f"{API}/x?b=2&a=", ("b", "a")))

    def test_un_valor_que_se_nombra_a_si_mismo_no_lo_cuelga(self):
        desde = time.monotonic()
        postman("https://a.test/{{a}}", variable=[{"key": "a", "value": "{{a}}" * 2000}, {"key": "b", "value": "{{a}}{{b}}"}])
        self.assertLess(time.monotonic() - desde, 1)


class FicherosRaros(unittest.TestCase):
    def leer(self, texto):
        ruta = carpeta_temporal(self) / "x.json"
        ruta.write_text(texto if isinstance(texto, str) else json.dumps(texto), encoding="utf-8")
        return importar_fichero(ruta)

    def test_con_cualquier_trozo_cambiado_lee_lo_demas(self):
        def huecos(cosa, camino=()):
            yield camino
            for clave, dentro in cosa.items() if isinstance(cosa, dict) else enumerate(cosa) if isinstance(cosa, list) else ():
                yield from huecos(dentro, (*camino, clave))
        ruta = carpeta_temporal(self) / "x.json"
        for bueno in (OPENAPI, POSTMAN):
            for camino in list(huecos(bueno))[1:]:
                for raro in (None, "", "x", "{{x}}", "https://[", 7, True, [], [None, 7, "x", []], {}, {"x": None}, {"$ref": "#/paths"}, {"$ref": 7}):
                    roto = copy.deepcopy(bueno)
                    dentro = roto
                    for clave in camino[:-1]:
                        dentro = dentro[clave]
                    dentro[camino[-1]] = raro
                    ruta.write_text(json.dumps(roto))
                    with self.subTest(camino=camino, raro=raro):
                        self.assertIn(importar_fichero(ruta).tipo, ("openapi", "postman"))

    def test_lo_que_no_sabe_leer_lo_dice_en_espanol(self):
        for texto, dice in (("openapi: 3.0.0\npaths:\n", "YAML"), ('{"openapi": \n nada}', "línea 2"), ("[" * 100_000, "JSON"), ("[]", "objeto"), ("{}", "OpenAPI"), ('{"hola": 1}', "OpenAPI")):
            with self.subTest(texto[:30]), self.assertRaisesRegex(ValueError, dice) as e:
                self.leer(texto)
            self.assertNotRegex(str(e.exception), "Expecting|recursion")

    def test_la_orden_no_ensena_errores_por_dentro(self):
        ruta = carpeta_temporal(self) / "x.json"
        ruta.write_text("swagger: '2.0'\n")
        codigo, _, errores = ojo("importar", ruta)
        self.assertEqual(codigo, 2)
        self.assertIn("YAML", errores)
        ruta.write_text(json.dumps(POSTMAN))
        codigo, salida, _ = ojo("importar", ruta)
        self.assertEqual(codigo, 0)
        self.assertIn("PUT https://eu.acme.test/v2/clientes/{id}?pagina=1  ?id,pagina,nombre,rol", salida)


if __name__ == "__main__":
    unittest.main()
