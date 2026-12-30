"""Paquetes que usa el código de un sitio y que en npm no son de nadie."""

import json
import unittest
from unittest import mock
from urllib.parse import unquote

from ojodedios.analisis import paquetes as nombres
from ojodedios.fases import paquetes, rastreo, web
from ojodedios.fuentes import ErrorFuente
from ojodedios.motor import Omitida
from tests.objetivo import TEXTO, con_sitio, pagina

DE_NPM = {"react", "lodash", "next"}
CON_DUENO = {"babel", "acme"}


class Leer(unittest.TestCase):
    def test_los_de_un_mapa_de_fuentes(self):
        ficheros = ["webpack:///./node_modules/react/index.js", "webpack:///./node_modules/@acme/ui/dist/boton.js", "../../node_modules/.pnpm/lodash@4.17.21/node_modules/lodash/map.js",
                    "webpack:///./src/App.js", "webpack:///webpack/bootstrap", "./node_modules/next/dist/compiled/x.js", "./node_modules/.vite/deps/y.js", "./node_modules/Con Espacios/z.js"]
        self.assertEqual(nombres.de_mapa(ficheros), {"react", "@acme/ui", "lodash", "next"})

    def test_los_de_un_package_json_aunque_vaya_dentro_de_otro_codigo(self):
        texto = 'var e={"name":"@acme/tienda","version":"1.0.0","dependencies":{"react":"^18.0.0","acme-cobros":"1.2.3","local":"file:../local","otro":"workspace:*","de-git":"git+ssh://git@acme.com/x.git"},"devDependencies":{"@acme/eslint":"~2.0.0"}};'
        self.assertEqual(nombres.de_texto(texto), {"react", "acme-cobros", "@acme/eslint"})
        for nada in ("", '"dependencies":{', '"dependencies":[1]', '"dependencies":{"../x":"1.0.0"}', "x" * 100_000):
            self.assertEqual(nombres.de_texto(nada), set())


class EnNpm(unittest.TestCase):
    def mirar(self, mapa=(), package=None, publica=True, contesta=None):
        def responder(p):
            return {"/": (200, [TEXTO], pagina('<script src="/app.js"></script>')), "/app.js": (200, [("Content-Type", "text/javascript")], b"let a = 1;\n//# sourceMappingURL=app.js.map"),
                    "/app.js.map": (200, [("Content-Type", "application/json")], json.dumps({"version": 3, "sources": list(mapa)}).encode()),
                    "/package.json": (200, [("Content-Type", "application/json")], json.dumps(package).encode()) if package else None}.get(p.ruta) or (404, [TEXTO], pagina("No está"))
        self.preguntas = []

        def npm(url, datos=None):
            self.preguntas.append(unquote(url))
            if contesta:
                raise contesta
            if "/-/org/" in url:
                return "{}" if url.split("/")[-2] in CON_DUENO else '{"error":"Scope not found"}'
            return '{"latest":"1.0.0"}' if url.split("/")[-2] in DE_NPM else '"Not Found"'
        ctx, sitio = con_sitio(self, responder, web, rastreo)
        with mock.patch.object(paquetes, "Descargador", return_value=npm), mock.patch.object(paquetes, "es_privada", return_value=not publica):
            self.resumen = paquetes.ejecutar(ctx)
        self.notas, self.tipos = ctx.estado.notas, {h.tipo for h in ctx.estado.hallazgos.values()}
        return {h.parametro: h for h in ctx.estado.hallazgos.values() if h.tipo == "paquete-sin-dueno"}

    def test_un_mapa_vacio_no_ensena_el_codigo_de_nadie(self):
        for ficheros, sale in ((["./node_modules/react/x.js"], True), ([], False)):
            self.mirar(ficheros, package={"dependencies": {"react": "1.0.0"}})
            self.assertEqual("mapa-de-fuentes" in self.tipos, sale)

    def test_solo_avisa_de_los_que_puede_registrar_cualquiera(self):
        hallados = self.mirar([f"webpack:///./node_modules/{n}/x.js" for n in ("react", "acme-cobros", "@acme/ui", "@acmeinterno/api", "@acmeinterno/otro")])
        self.assertEqual(set(hallados), {"acme-cobros", "@acmeinterno"})
        self.assertIn("@acmeinterno/api y @acmeinterno/otro", hallados["@acmeinterno"].evidencia)
        h = hallados["acme-cobros"]
        self.assertEqual((h.severidad, h.confianza), ("alta", "probable"))
        self.assertTrue(h.url.endswith("/app.js.map"))
        self.assertIn("No lo registres", h.descripcion)
        self.assertEqual(sum("/-/org/acmeinterno/" in p for p in self.preguntas), 1)  # por cada dueño se pregunta una vez

    def test_tambien_lo_que_dice_un_package_json_a_la_vista(self):
        h, = self.mirar(package={"name": "x", "dependencies": {"react": "1.0.0", "acme-cobros": "1.0.0"}}).values()
        self.assertTrue(h.url.endswith("/package.json"))

    def test_a_npm_solo_le_llegan_los_nombres_de_los_paquetes(self):
        self.mirar(["webpack:///./node_modules/acme-cobros/x.js"])
        self.assertEqual([p.partition("npmjs.org")[2] for p in self.preguntas], ["/-/package/acme-cobros/dist-tags"])

    def test_si_npm_no_contesta_no_dice_que_esten_libres(self):
        self.assertEqual(self.mirar(["webpack:///./node_modules/acme-cobros/x.js"], contesta=ErrorFuente("HTTP 503")), {})
        self.assertTrue(any("npm" in n for n in self.notas))

    def test_en_una_red_interna_o_sin_paquetes_no_pregunta_nada(self):
        for de_dentro, mapa in ((False, ["webpack:///./node_modules/acme-cobros/x.js"]), (True, ["webpack:///./src/a.js"])):
            with self.assertRaises(Omitida):
                self.mirar(mapa, publica=de_dentro)
            self.assertEqual(self.preguntas, [])
