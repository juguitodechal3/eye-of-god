"""El servidor de la ventana: qué contesta y, sobre todo, a quién no."""

import http.client
import json
import re
import threading
import time
import unittest
from dataclasses import asdict
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode

from ojodedios import arte, escaneo, externas, gustos, hosts, programas, vigilar
from ojodedios.gustos import AZAR, Gustos
from ojodedios.modelo import Hallazgo
from ojodedios.motor import Fase
from ojodedios.panteon import DIOSES
from ojodedios.programa import servidor
from ojodedios.programa.pedido import MODOS, PERMISOS
from ojodedios.programa.servidor import Servidor
from ojodedios.programa.trabajo import Trabajo
from tests.laboratorio import carpeta_temporal

PEDIDO = {"objetivo": "127.0.0.1", "permiso": "mio", "modo": "normal"}


class ConServidor(unittest.TestCase):
    def setUp(self):
        parche = mock.patch.object(escaneo, "FASES", [Fase("dns", "Nombres", lambda c: "un nombre"), Fase("web", "Sitios", lambda c: "ninguno")])
        parche.start()
        self.addCleanup(parche.stop)
        self.t = Trabajo(carpeta_temporal(self) / "resultados")
        self.s = Servidor(self.t)
        self.s.empezar()
        self.addCleanup(self.s.cerrar)
        self.addCleanup(self.t.esperar, 5)

    def pedir(self, metodo, ruta, cuerpo=None, **cabeceras):
        """Lo que manda la ventana, salvo lo que se cambie. Con None no va esa cabecera."""
        propias = {"Host": self.s.sitio, "X-Clave": self.s.clave, "Origin": f"http://{self.s.sitio}", "Content-Type": "application/json"}
        cabeceras = {k: v for k, v in (propias | {k.replace("_", "-"): v for k, v in cabeceras.items()}).items() if v is not None}
        datos = cuerpo if isinstance(cuerpo, (bytes, type(None))) else json.dumps(cuerpo).encode()
        c = http.client.HTTPConnection("127.0.0.1", self.s.puerto, timeout=5)
        try:
            c.putrequest(metodo, ruta, skip_host=True, skip_accept_encoding=True)
            for k, v in cabeceras.items():
                c.putheader(k, v)
            if datos is not None:
                c.putheader("Content-Length", str(len(datos)))
            c.endheaders(datos)
            r = c.getresponse()
            return r.status, dict(r.getheaders()), r.read()
        finally:
            c.close()

    def api(self, metodo, ruta, cuerpo=None, **cabeceras):
        estado, _, texto = self.pedir(metodo, f"/api/{ruta}", cuerpo, **cabeceras)
        return estado, json.loads(texto)

    def escanear(self):
        estado, r = self.api("POST", "escanear", PEDIDO)
        self.assertEqual(estado, 200, r)
        self.assertTrue(self.t.esperar(5))
        return r["id"]


class Puerta(ConServidor):
    def test_solo_escucha_en_este_equipo(self):
        self.assertEqual(self.s.server_address[0], "127.0.0.1")

    def test_la_clave_no_se_puede_adivinar_y_cambia_cada_vez(self):
        otro = Servidor(self.t)
        self.addCleanup(otro.server_close)
        self.assertNotEqual(otro.clave, self.s.clave)
        self.assertGreaterEqual(len(self.s.clave), 40)
        self.assertEqual(self.s.direccion, f"http://{self.s.sitio}/#{self.s.clave}")

    def test_sin_la_clave_no_se_cuenta_ni_se_hace_nada(self):
        for clave in (None, "", "x", self.s.clave[:-1], self.s.clave + "x", "ñ"):
            for metodo, ruta, cuerpo in (("GET", "inicio", None), ("GET", "avance", None), ("POST", "escanear", PEDIDO), ("POST", "parar", {}), ("POST", "alcance", PEDIDO), ("GET", "gustos", None), ("POST", "gustos", {"dios": "kratos"})):
                with self.subTest(f"{clave} {metodo} {ruta}"):
                    self.assertEqual(self.api(metodo, ruta, cuerpo, X_Clave=clave)[0], 403)
        self.assertFalse(self.t.raiz.exists())

    def test_otra_pagina_del_navegador_no_puede_mandar(self):
        for cambios in ({"Origin": "http://malo.example"}, {"Origin": "null"}, {"Host": "malo.example"}, {"Host": f"malo.example:{self.s.puerto}"}, {"Host": None}, {"Content_Type": "text/plain"}, {"Content_Type": None}):
            with self.subTest(cambios):
                self.assertIn(self.pedir("POST", "/api/escanear", PEDIDO, **cambios)[0], (400, 403, 415))
        self.assertFalse(self.t.raiz.exists())

    def test_un_nombre_que_apunte_aqui_no_ve_ni_la_portada(self):
        for ruta in ("/", "/programa.js", "/api/inicio"):
            self.assertEqual(self.pedir("GET", ruta, Host=f"malo.example:{self.s.puerto}")[0], 403)

    def test_solo_da_los_ficheros_suyos(self):
        for ruta in ("/../cli.py", "/..%2fcli.py", "/%2e%2e/cli.py", "/web/index.html", "//etc/passwd", "/pedido.py", "/informe", "/informe/a/b/c", "/api/", "/api/nada", "/x"):
            with self.subTest(ruta):
                self.assertEqual(self.pedir("GET", ruta)[0], 404)
        self.assertIn(self.pedir("PUT", "/api/parar", {})[0], (404, 405, 501))
        self.assertEqual(self.pedir("GET", "/api/escanear")[0], 404)
        self.assertEqual(self.pedir("POST", "/api/inicio", {})[0], 404)

    def test_lo_que_no_se_entiende_no_rompe_nada(self):
        for cuerpo in (b"", b"{]", b"[]", b"7", b"null", b'"x"', b"\xff", b"[" * 100_000):
            with self.subTest(cuerpo[:10]):
                self.assertEqual(self.pedir("POST", "/api/escanear", cuerpo)[0], 400)
        self.assertEqual(self.pedir("POST", "/api/escanear", b"{" + b" " * 200_000 + b"}")[0], 413)
        self.assertEqual(self.api("GET", "avance?desde=-3x")[0], 200)
        self.assertEqual(self.api("GET", "inicio")[0], 200)

    def test_todo_va_con_sus_cerrojos(self):
        for ruta in ("/", "/programa.js", "/tema.css", "/api/inicio", "/nada"):
            with self.subTest(ruta):
                c = self.pedir("GET", ruta)[1]
                self.assertEqual((c["X-Content-Type-Options"], c["Referrer-Policy"], c["Cache-Control"]), ("nosniff", "no-referrer", "no-store"))
                self.assertIn("default-src 'none'", c["Content-Security-Policy"])
                self.assertNotIn("unsafe", c["Content-Security-Policy"])
                self.assertIn("frame-ancestors 'none'", c["Content-Security-Policy"])
                self.assertNotIn("Access-Control-Allow-Origin", c)
                self.assertNotIn("Python", c.get("Server", ""))


class Ordenes(ConServidor):
    def test_explica_el_alcance_mientras_se_escribe(self):
        estado, r = self.api("POST", "alcance", {"objetivo": "acme.com", "subdominios": True})
        self.assertEqual((estado, r["miras"]), (200, ["acme.com y todos sus subdominios"]))
        self.assertEqual(self.api("POST", "alcance", {"objetivo": "10.0.0.300"}), (400, {"error": "«10.0.0.300» no es una IP ni un rango válido. Un rango se escribe así: 198.51.100.0/24, sin puerto ni barra final.", "campo": "objetivo"}))

    def test_escanear_de_principio_a_fin(self):
        self.assertEqual(self.api("GET", "avance"), (200, {"animo": "calma"}))
        i = self.escanear()
        estado, v = self.api("GET", "avance?desde=0")
        self.assertEqual((estado, v["id"], v["animo"]), (200, i, "nadie"))
        self.assertRegex(v["informe"], rf"^/informe/{re.escape(i)}/[\w-]{{40,}}$")
        estado, inicio = self.api("GET", "inicio")
        self.assertEqual([(e["id"], e["informe"]) for e in inicio["anteriores"]], [(i, v["informe"])])
        self.assertEqual((inicio["severidades"]["critica"], inicio["ritmos"]["laboratorio"], inicio["ritmos"][""]), (["crítica", "críticas"], "150", "10"))

    def test_dice_con_que_herramientas_cuenta(self):
        with mock.patch.object(externas, "instalada", {"nmap": "/usr/bin/nmap"}.get):
            _, inicio = self.api("GET", "inicio")
        self.assertEqual([(h["nombre"], h["lista"]) for h in inicio["herramientas"]], [(e.nombre, e.nombre == "nmap") for e in externas.CATALOGO])

    def test_dice_en_que_campo_esta_lo_que_falta(self):
        self.assertEqual(self.api("POST", "escanear", PEDIDO | {"permiso": ""})[1]["campo"], "permiso")
        self.assertFalse(self.t.raiz.exists())

    def test_seguir_y_repetir_uno_que_no_existe(self):
        for orden in ("seguir", "repetir", "abrir"):
            with self.subTest(orden):
                self.assertEqual(self.api("POST", orden, {"id": "../../etc", "que": "carpeta"})[0], 400)

    def test_repetir(self):
        i = self.escanear()
        self.assertEqual(self.api("POST", "repetir", {"id": i})[0], 200)
        self.assertTrue(self.t.esperar(5))
        self.assertEqual(len(self.t.anteriores()), 2)

    def test_abrir_solo_abre_lo_de_ese_escaneo(self):
        i = self.escanear()
        with mock.patch.object(servidor.subprocess, "Popen") as lanzado:
            self.assertEqual(self.api("POST", "abrir", {"id": i, "que": "carpeta"})[0], 200)
            self.assertEqual(self.api("POST", "abrir", {"id": i, "que": "informe"})[0], 200)
            self.assertEqual(self.api("POST", "abrir", {"id": i, "que": "/etc/passwd"})[0], 400)
        self.assertEqual([c.args[0] for c in lanzado.call_args_list], [["xdg-open", str(self.t.raiz / i)], ["xdg-open", str(self.t.raiz / i / "informe.html")]])

    def test_un_fallo_de_dentro_se_dice_sin_ensenar_las_tripas(self):
        with mock.patch.object(self.t, "anteriores", side_effect=RuntimeError("detalle interno")), self.assertLogs("eyeofgod") as registro:
            estado, r = self.api("GET", "inicio")
        self.assertIn("detalle interno", registro.output[0])
        self.assertEqual(estado, 500)
        self.assertNotIn("detalle interno", json.dumps(r))


class Cola(ConServidor):
    """Un pedido más con otro en marcha."""

    def setUp(self):
        super().setUp()
        self.puerta = threading.Event()
        escaneo.FASES[1] = Fase("web", "Sitios", lambda c: self.puerta.wait(5) and "ninguno")
        self.addCleanup(self.puerta.set)

    def test_se_pone_detras_se_ve_y_se_quita(self):
        self.api("POST", "escanear", PEDIDO)
        self.assertEqual(self.api("POST", "escanear", PEDIDO)[0], 400)  # sin pedir la cola, uno cada vez
        for nombre in ("Dos", "Tres"):
            self.assertEqual(self.api("POST", "escanear", PEDIDO | {"nombre": nombre, "cola": True}), (200, {"id": ""}))
        _, v = self.api("GET", "avance")
        self.assertEqual([e["programa"] for e in v["cola"]], ["Dos", "Tres"])
        self.assertEqual(self.api("POST", "quitar", {"numero": v["cola"][0]["numero"]})[0], 200)
        self.assertEqual([e["programa"] for e in self.api("GET", "avance")[1]["cola"]], ["Tres"])
        self.assertEqual(self.api("POST", "quitar", {"numero": "x"})[0], 400)

    def test_el_informe_del_que_ya_ha_acabado_se_puede_abrir(self):
        self.api("POST", "escanear", PEDIDO)
        self.api("POST", "escanear", PEDIDO | {"nombre": "Dos", "cola": True})
        self.puerta.set()
        limite = time.monotonic() + 5
        while not (acabados := self.api("GET", "avance")[1]["acabados"]) and time.monotonic() < limite:
            time.sleep(0.01)
        self.assertEqual(self.pedir("GET", acabados[0]["informe"])[0], 200)

    def test_seguir_la_cola_despues_de_parar(self):
        self.api("POST", "escanear", PEDIDO)
        self.api("POST", "escanear", PEDIDO | {"nombre": "Dos", "cola": True})
        self.api("POST", "parar", {})
        self.assertTrue(self.t.esperar(5))
        self.assertTrue(self.api("GET", "avance")[1]["cola_quieta"])
        estado, r = self.api("POST", "seguir-cola", {})
        self.assertEqual((estado, r["id"].split("/")[0]), (200, "dos"))

    def test_al_cerrar_se_guarda_la_cola(self):
        self.api("POST", "escanear", PEDIDO)
        self.api("POST", "escanear", PEDIDO | {"nombre": "Dos", "cola": True})
        self.t.parar()
        self.assertTrue(self.t.esperar(5))
        with mock.patch.object(self.s, "shutdown"), mock.patch.object(self.s, "server_close"):
            self.s.cerrar()
        self.assertEqual({e["programa"]: e["terminado"] for e in self.t.anteriores()}, {"127.0.0.1": False, "Dos": False})


class Panel(ConServidor):
    """Lo que hace cada cosa se prueba en `test_panel`: aquí, que se llega y que no se sale de los escaneos."""

    def setUp(self):
        super().setUp()
        escaneo.FASES[1] = Fase("web", "Sitios", lambda c: c.hallazgo(Hallazgo("t", "Un fallo", "alta", "confirmada", "127.0.0.1", url="http://127.0.0.1/x")) or "uno")
        self.id = self.escanear()

    def ver(self, orden, **datos):
        return self.api("GET", f"{orden}?{urlencode({'id': self.id} | datos)}")

    def test_repasar_marcar_y_reportar(self):
        estado, v = self.ver("fallos")
        fallo, = v["fallos"]
        self.assertEqual((estado, fallo["titulo"], fallo["estado"]), (200, "Un fallo", ""))
        self.assertEqual(self.api("POST", "marcar", {"id": self.id, "fallo": fallo["id"], "estado": "reportado", "nota": "x"})[1]["estado"], "reportado")
        self.assertEqual(self.ver("fallos")[1]["fallos"][0]["nota"], "x")
        self.assertIn("Gravedad", self.ver("reporte", fallo=fallo["id"])[1]["texto"])
        self.assertIn("Severity", self.ver("reporte", fallo=fallo["id"], idioma="en")[1]["texto"])
        self.assertEqual(self.api("POST", "marcar", {"id": self.id, "fallo": "nada", "estado": "falso", "nota": ""})[0], 400)
        self.assertEqual(self.api("POST", "marcar", {"id": self.id})[0], 400)

    def test_comparar(self):
        self.assertIn("más viejo", self.ver("comparar")[1]["entre"])
        otra = self.escanear()
        estado, v = self.api("GET", f"comparar?{urlencode({'id': otra})}")
        self.assertEqual((estado, v["con"], v["siguen"]), (200, self.id, "Sigue 1 fallo de antes. Lo demás está igual."))
        self.assertEqual(self.ver("comparar", con=otra)[1]["con"], otra)

    def test_nombres_y_vigilar_hablan_con_el_sistema_solo_si_se_manda(self):
        with mock.patch.object(hosts.subprocess, "run") as sistema, mock.patch.object(hosts, "HOSTS", self.t.raiz / "hosts"):
            self.assertEqual(self.ver("nombres")[1]["faltan"], [])
            self.assertEqual(self.api("POST", "apuntar", {"id": self.id})[1]["puestas"], [])
            self.assertEqual(self.api("POST", "borrar-nombres", {"id": self.id})[0], 200)
        sistema.assert_not_called()
        with mock.patch.object(vigilar, "vigilados", return_value=[]), mock.patch.object(vigilar, "encender") as encender:
            self.assertIsNone(self.ver("vigilado")[1]["ahora"])
            encender.assert_not_called()
            self.assertEqual(self.api("POST", "vigilar", {"id": self.id, "cada": "1d"})[0], 200)
        encender.assert_called_once_with(self.t.raiz / "127-0-0-1/vigilar.txt", "1d", self.t.raiz)

    def test_traer(self):
        with mock.patch.object(programas, "traer", return_value=programas.Programa("Acme", "x", "acme.com\n", dentro=1)):
            self.assertEqual(self.api("POST", "traer", {"direccion": "hackerone/acme"})[1]["objetivo"], "acme.com")
        self.assertEqual(self.api("POST", "traer", {"direccion": "acme.com"})[0], 400)
        self.assertEqual(self.api("POST", "traer", {})[0], 400)

    def test_de_un_escaneo_que_no_es_suyo_no_se_dice_nada(self):
        for orden in ("fallos", "comparar", "nombres", "vigilado", "reporte"):
            for malo in ("../../etc", "", "x/2026-01-01_000000"):
                with self.subTest(orden=orden, id=malo):
                    self.assertEqual(self.ver(orden, id=malo)[0], 400)
        for orden in ("marcar", "apuntar", "borrar-nombres", "vigilar"):
            with self.subTest(orden):
                self.assertEqual(self.api("POST", orden, {"id": "../../etc", "cada": "1d"})[0], 400)
        self.assertEqual(self.ver("comparar", con="../../etc")[0], 400)
        for orden in ("marcar", "apuntar", "borrar-nombres", "vigilar", "traer", "quitar", "seguir-cola"):
            with self.subTest(orden):
                self.assertEqual(self.api("GET", f"{orden}?id={self.id}")[0], 404)
                self.assertEqual(self.api("POST", orden, {"id": self.id}, X_Clave="x")[0], 403)


class Personalizar(ConServidor):
    def setUp(self):
        super().setUp()
        self.fichero = self.t.raiz.with_name("gustos.json")
        self.enterContext(mock.patch.object(gustos, "FICHERO", self.fichero))

    def test_cuenta_como_esta_todo_y_a_quien_se_puede_elegir(self):
        estado, r = self.api("GET", "gustos")
        self.assertEqual((estado, r["gustos"], r["como_venia"], r["mira"]), (200, asdict(Gustos()), asdict(Gustos()), "zeus"))
        self.assertEqual(list(r["dioses"]), [*DIOSES, AZAR])
        kratos = arte.retrato("kratos")
        self.assertEqual(r["dioses"]["kratos"], {"nombre": "Kratos", "titulo": DIOSES["kratos"].titulo, "lema": DIOSES["kratos"].lema, "letras": list(kratos.letras), "tintas": list(kratos.tintas)})
        self.assertFalse(self.fichero.exists())

    def test_lo_que_se_cambia_queda_guardado(self):
        estado, r = self.api("POST", "gustos", {"dios": "kratos", "volumen": 20})
        self.assertEqual((estado, r), (200, {"gustos": asdict(Gustos(dios="kratos", volumen=20)), "mira": "kratos"}))
        self.assertEqual(self.api("GET", "gustos")[1]["gustos"], r["gustos"])
        self.assertEqual(gustos.cargar(), Gustos(dios="kratos", volumen=20))

    def test_lo_que_no_vale_se_dice_y_no_se_guarda(self):
        for malo in ({"dios": "thor"}, {"volumen": 1000}, {"nada": 1}, {"lema": "x" * 1000}):
            with self.subTest(malo):
                estado, r = self.api("POST", "gustos", malo)
                self.assertEqual(estado, 400)
                self.assertRegex(r["error"], r"^\S.{10,}\.$")
        self.assertFalse(self.fichero.exists())

    def test_si_no_se_puede_escribir_dice_donde(self):
        with mock.patch.object(gustos, "FICHERO", Path("/dev/null/gustos.json")):
            estado, r = self.api("POST", "gustos", {"dios": "kratos"})
        self.assertEqual(estado, 400)
        self.assertIn("/dev/null/gustos.json", r["error"])

    def test_el_tema_trae_los_colores_de_todos_salvo_en_papel(self):
        tema = self.pedir("GET", "/tema.css", X_Clave=None)[2].decode()
        en_pantalla = tema[tema.index("@media screen"):]
        for clave, dios in DIOSES.items():
            self.assertIn(f'[data-colores="{clave}"] {{ {dios.estilo} }}', en_pantalla)
        self.assertEqual(en_pantalla.count("{"), en_pantalla.count("}"))

    def test_los_informes_salen_con_el_dios_elegido(self):
        i = self.escanear()
        self.api("POST", "gustos", {"dios": "kratos"})
        pagina = self.pedir("GET", self.api("GET", "avance")[1]["informe"], X_Clave=None, Origin=None)[2].decode()
        self.assertIn(DIOSES["kratos"].estilo, pagina)
        with mock.patch.object(servidor.subprocess, "Popen"):
            self.api("POST", "abrir", {"id": i, "que": "informe"})
        self.assertIn(DIOSES["kratos"].estilo, (self.t.raiz / i / "informe.html").read_text(encoding="utf-8"))


class Informes(ConServidor):
    def test_el_informe_va_en_una_caja_cerrada(self):
        i = self.escanear()
        ruta = self.api("GET", "avance")[1]["informe"]
        estado, cabeceras, pagina = self.pedir("GET", ruta, X_Clave=None, Origin=None)
        self.assertEqual(estado, 200)
        self.assertIn("informe de Eye of God", pagina.decode())
        politica = cabeceras["Content-Security-Policy"]
        self.assertRegex(politica, r"^sandbox ")
        self.assertNotIn("allow-same-origin", politica)
        self.assertIn("frame-ancestors 'self'", politica)
        self.assertNotIn(self.s.clave, pagina.decode())
        self.assertNotIn(self.s.clave, ruta)
        self.assertIn(i, ruta)

    def test_cada_informe_tiene_su_firma(self):
        self.escanear()
        uno, otro = self.escanear(), self.api("GET", "avance")[1]["informe"]
        self.assertIn(uno, otro)
        rutas = [e["informe"] for e in self.api("GET", "inicio")[1]["anteriores"]]
        self.assertEqual(len(set(rutas)), 2)
        base, firma = rutas[0].rsplit("/", 1)
        for mala in (f"{base}/", f"{base}/x", base, f"{base}/{firma[:-1]}", rutas[1].rsplit("/", 1)[0] + f"/{firma}", f"/informe/../../etc/{firma}"):
            with self.subTest(mala):
                self.assertEqual(self.pedir("GET", mala)[0], 404)


class Paginas(ConServidor):
    """La página va con una política que no deja nada escrito dentro: aquí se comprueba que no lo hay."""

    def setUp(self):
        super().setUp()
        self.html = self.pedir("GET", "/", X_Clave=None, Origin=None)[2].decode()

    def test_no_lleva_nada_que_su_politica_vaya_a_bloquear(self):
        self.assertNotRegex(self.html, r"<style|\sstyle=|\son\w+=|javascript:|<script(?![^>]*\ssrc=)")
        self.assertNotRegex(self.html, r"(?:src|href)=\"(?:https?:)?//")

    def test_todo_lo_que_carga_existe(self):
        for ruta in re.findall(r"(?:src|href)=\"([^\"#]+)\"", self.html):
            with self.subTest(ruta):
                self.assertEqual(self.pedir("GET", ruta if ruta.startswith("/") else f"/{ruta}", X_Clave=None)[0], 200)

    def test_el_formulario_y_el_programa_hablan_de_lo_mismo(self):
        def valores(nombre):
            return set(re.findall(rf"<input[^>]*name=\"{nombre}\"[^>]*value=\"(\w+)\"", self.html))
        self.assertEqual(valores("permiso"), set(PERMISOS))
        self.assertEqual(valores("modo"), set(MODOS))
        for gusto in ("letras", "tormenta", "voz"):
            self.assertEqual(valores(gusto), set(gustos.VALEN[gusto]))

    def test_se_puede_personalizar_todo_lo_que_se_guarda(self):
        formulario = re.search(r"<form id=\"gustos\".*?</form>", self.html, re.S)[0]
        campos = {re.search(r"name=\"(\w+)\"", campo)[1]: campo for campo in re.findall(r"<input[^>]*>", formulario)}
        self.assertEqual(set(campos) | {"dios", "colores"}, set(asdict(Gustos())))  # esos dos los pone el programa, con lo que diga el servidor
        for gusto, valor in asdict(Gustos()).items():
            with self.subTest(gusto):
                if isinstance(valor, bool):
                    self.assertIn('type="checkbox"', campos[gusto])
                elif gusto in gustos.CABEN:
                    self.assertIn(f'maxlength="{gustos.CABEN[gusto]}"', campos[gusto])
        self.assertRegex(campos["volumen"], r'type="range".*min="0" max="100"')

    def test_cada_elemento_que_usa_el_programa_esta_en_la_pagina(self):
        programa = "".join(self.pedir("GET", f"/{fichero}.js")[2].decode() for fichero in ("programa", "charla", "panel"))
        usados = set(re.findall(r"\bde\(\"([\w-]+)\"\)", programa))
        self.assertGreater(len(usados), 20)
        self.assertEqual(usados - set(re.findall(r"\bid=\"([\w-]+)\"", self.html)), set())
        ids = re.findall(r"\bid=\"([\w-]+)\"", self.html)
        self.assertEqual(len(ids), len(set(ids)))

    def test_ningun_dato_se_pinta_como_html(self):
        for fichero in ("programa.js", "charla.js", "panel.js", "arte.js", "render.js"):
            codigo = self.pedir("GET", f"/{fichero}")[2].decode()
            self.assertNotRegex(codigo, r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function")


if __name__ == "__main__":
    unittest.main()
