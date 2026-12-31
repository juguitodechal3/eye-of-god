"""Que un resultado de nuclei se entienda: qué es, por qué importa, qué se vio y qué mirar después."""

import json
import time
import unittest
from unittest import mock

from ojodedios import plantillas
from ojodedios.analisis import de_nuclei
from ojodedios.fases import nuclei
from ojodedios.informe.ingles import prueba_en_ingles
from ojodedios.informe.reporte import reporte
from tests.objetivo import TEXTO, con_sitio, pagina


def salida(sitio, ruta, ident="cosa", nombre="Cosa", gravedad="medium", etiquetas=(), contesta=None, **mas):
    """Una línea como las que escribe nuclei."""
    info = {"name": nombre, "severity": gravedad, "tags": list(etiquetas), **mas.pop("info", {})}
    return {"template-id": ident, "info": info, "type": "http", "matched-at": sitio.base + ruta, "request": f"GET {ruta} HTTP/1.1\r\nHost: x\r\n\r\n",
            "response": contesta or "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<title>Panel de Zeus</title>", **mas}


class ConResultados(unittest.TestCase):
    def anotar(self, *lineas, responder=lambda p: (404, [], b""), comprobar=False):
        ctx, sitio = con_sitio(self, responder)
        ctx.estado.webs[sitio.base] = {"host": "127.0.0.1", "puerto": sitio.puerto, "tecnologias": {}}
        por_ver = []
        self.anotadas = [nuclei._anotar(ctx, json.dumps(l(sitio)), por_ver=por_ver) for l in lineas]
        if comprobar:
            nuclei._descartar_de_pega(ctx, por_ver)
        self.ctx, self.sitio = ctx, sitio
        return list(ctx.estado.hallazgos.values())


class SeEntiende(ConResultados):
    def test_un_cve_dice_que_es_su_nota_si_se_usa_y_que_mirar(self):
        h, = self.anotar(lambda s: salida(s, "/x", "CVE-2024-1", "Olimpo < 3 - RCE", "critical", ["cve", "rce", "kev"], info={
            "description": "Olimpo allows RCE.", "impact": "Full takeover.", "remediation": "Update to 3.",
            "classification": {"cve-id": ["cve-2024-1"], "cvss-score": 9.8, "epss-score": 0.97}, "metadata": {"product": "olimpo"}}))
        for trozo in ("CVE-2024-1", "9.8 de 10", "ya se usa en ataques reales", "97 %", "olimpo", "Qué mirar ahora:", "Olimpo allows RCE. Full takeover."):
            self.assertIn(trozo, h.descripcion)
        self.assertIn("Update to 3.", h.remedio)
        self.assertRegex(h.remedio, "^Actualiza")

    def test_la_prueba_dice_lo_que_contesto(self):
        h, = self.anotar(lambda s: salida(s, "/admin", etiquetas=["panel"], **{"matcher-name": "zeus", "extracted-results": ["3.1"]}))
        for trozo in ("plantilla cosa", "acertó con «zeus»", "leyó: 3.1", "contestó 200", "«Panel de Zeus»"):
            self.assertIn(trozo, h.evidencia)

    def dice(self, nombre, gravedad, *etiquetas, ident="cosa", **info):
        h, = self.anotar(lambda s: salida(s, "/x", ident, nombre, gravedad, etiquetas, info=info))
        return h.descripcion, h.remedio

    def test_cada_clase_se_explica(self):
        etiquetas = ("rce", "sqli", "lfi", "ssrf", "xss", "redirect", "unauth", "exposure", "misconfig", "panel", "tech", "swagger", "loquesea")
        dichos = {self.dice("Cosa", "high", e)[0] for e in etiquetas}
        self.assertEqual(len(dichos), len(etiquetas))
        for d in dichos:
            self.assertIn("Qué mirar ahora:", d)
            self.assertNotIn("como un dato", d)

    def test_lo_informativo_se_distingue_de_un_fallo(self):
        for nombre, etiquetas in (("Olimpo Panel - Detect", ["panel"]), ("Olimpo - Detect", ["tech"]), ("Swagger", ["swagger"]), ("Cosa", []), ("Password Reset Panel", ["panel"]),
                                  ("Yarn Lock File Disclosure", ["exposure"]), ("Wordfence Security – Firewall, Malware Scan, and Login Security Detection", ["tech"])):
            self.assertIn("como un dato, no como un fallo", self.dice(nombre, "info", *etiquetas)[0], nombre)

    def test_lo_serio_no_se_da_por_inofensivo_aunque_nuclei_no_lo_valore(self):
        """Todos salen de plantillas de verdad."""
        for nombre, gravedad, etiquetas, trozo in (
                ("Kube API Secrets", "info", ["tech", "k8s"], "clave"), ("Exposed Docker API", "info", ["docker", "unauth", "misconfig"], "sin contraseña"),
                ("Shiro <= 1.2.4 Deserialization Detection", "unknown", ["shiro", "deserialization", "rce"], "ejecutar órdenes"), ("Deadbolt Ransomware Detection", "info", ["ransomware"], "ya ha entrado"), ("Subdomain takeover AWS S3", "info", ["aws", "takeover", "misconfig"], "ya no es de nadie"),
                ("Hardcoded .npmrc AuthToken", "info", ["npm", "exposure"], "clave"), ("UpdraftPlus Plugin Pem Key", "info", ["wp-plugin"], "clave")):
            with self.subTest(nombre):
                dicho, _ = self.dice(nombre, gravedad, *etiquetas)
                self.assertIn(trozo, dicho)
                self.assertIn("puede ser un fallo", dicho)

    def test_el_titulo_manda_mas_que_las_etiquetas(self):
        """Todos salen de plantillas de verdad, con etiquetas que confunden."""
        for nombre, etiquetas, trozo in (
                ("Fortinet FortiSIEM - OS Command Injection", ["cve", "injection", "unauth"], "ejecutar órdenes en el servidor"), ("Plone Docker - Host Header Injection", ["cve", "xss", "host-header", "injection"], "nombre que le manda"),
                ("LiteSpeed Cache <= 6.4.1 - Sensitive Information Exposure", ["cve", "info-leak", "takeover"], "deberían ser internos"), ("Jetbrains Takeover Detection", ["takeover"], "ya no es de nadie"),
                ("iTop - User Enumeration via REST Endpoint", ["cve", "enum", "unauth"], "qué cuentas existen"), ("dash-uploader - Denial-of-Service via flowTotalChunks", ["cve", "unauth"], "sin servicio"),
                ("Movies <= 0.6 - Cross-Site Scripting", ["cve", "xss", "unauth"], "navegador de quien la abra"), ("D-Link - Command Injection and Backdoor Account", ["cve", "backdoor", "rce"], "ejecutar órdenes en el servidor"), ("vSFTPD 2.3.4 - Backdoor", ["cve", "backdoor"], "entrada oculta"),
                ("WP Background Takeover Advertisements - Local File Inclusion", ["cve", "lfi"], "leer ficheros"), ("Cosa - LDAP Injection", ["cve", "injection"], "otros ya han descrito")):
            with self.subTest(nombre):
                self.assertIn(trozo, self.dice(nombre, "high", *etiquetas, ident="CVE-2024-1" if "cve" in etiquetas else "cosa")[0])

    def test_sin_descripcion_ni_respuesta_tambien_dice_algo(self):
        h, = self.anotar(lambda s: {"template-id": "x", "info": {"name": "X"}, "matched-at": s.base + "/"})
        self.assertGreater(len(h.descripcion), 60)
        self.assertNotIn("inglés", h.descripcion)

    def test_datos_raros_no_lo_rompen(self):
        raros = ({"classification": None, "metadata": None, "tags": None}, {"classification": {"cve-id": None, "cvss-score": "x", "epss-score": []}, "tags": "cve,rce"},
                 {"classification": [], "metadata": "x", "tags": [1, None], "description": None, "remediation": 5, "impact": ["a"], "reference": None})
        self.assertEqual(len(self.anotar(*(lambda s, n=n, i=i: salida(s, f"/{n}", info=i, contesta="\0basura") for n, i in enumerate(raros)))), 3)

    def test_las_claves_que_lea_no_se_ensenan(self):
        clave = "AKIAQ7R2M9X4L1P8Z3W6"
        h, = self.anotar(lambda s: salida(s, "/k.js", etiquetas=["token", "exposure"], **{"extracted-results": [clave], "curl-command": "curl x"}))
        self.assertNotIn(clave, json.dumps(vars(h)) + json.dumps(self.ctx.estado.notas))
        self.assertIn("completo en secretos.jsonl", h.evidencia)
        self.assertIn(clave, (self.ctx.carpeta / "secretos.jsonl").read_text())

    def test_una_clave_nunca_se_da_por_un_simple_dato(self):
        h, = self.anotar(lambda s: salida(s, "/k.js", gravedad="info", etiquetas=["token", "exposure"]))
        self.assertNotIn("no es un fallo", h.descripcion.lower())
        self.assertIn("clave", h.descripcion)

    def test_dos_datos_que_empiezan_igual_no_son_el_mismo(self):
        self.assertEqual(len(self.anotar(*(lambda s, r=r, v=v: salida(s, r, gravedad="info", **{"extracted-results": [v]}) for r, v in (("/a", "1.24"), ("/b", "1.2"), ("/c", "1.24"))))), 2)

    def test_una_clave_suelta_tambien_se_tapa(self):
        """Muchas plantillas sacan solo lo de detrás de «"password":», sin decir en ningún sitio que es una clave."""
        dentro = 'HTTP/1.1 200 OK\r\n\r\n{"user":"zeusadmin","password":"Rayo-del-0limpo","v":"1.2.3"}'
        for mas in ({"contesta": dentro}, {"extractor-name": "access_token"}, {"nombre": "Django Secret Key Exposure"}):
            with self.subTest(mas):
                h, = self.anotar(lambda s: salida(s, "/k", etiquetas=["exposure"], **mas, **{"extracted-results": ["Rayo-del-0limpo", "1.2.3"]}))
                self.assertNotIn("Rayo-del-0limpo", json.dumps(vars(h)))
                self.assertIn("1.2.3", h.evidencia)
                self.assertIn("Rayo-del-0limpo", (self.ctx.carpeta / "secretos.jsonl").read_text())

    def test_se_tapa_lo_que_va_detras_de_su_nombre(self):
        """Así sacan las claves plantillas de verdad: con el nombre delante, o sueltas pero diciendo qué son."""
        for leido, mas in (('syspasswd="Zeus2024Olimpo"', {}), ("access_token: Zeus2024Olimpo", {}), ('"do_key": "Zeus2024Olimpo"', {}), ("accessKey: abcd1 secretKey: Zeus2024Olimpo", {}), ("EncryptedPassword :Zeus2024Olimpo", {}),
                           ("Token:Zeus2024Olimpo", {}), ("Password: 48213377", {}), ("Zeus2024Olimpo", {"extractor-name": "APP_KEY"}), ("Zeus2024Olimpo", {"extractor-name": "adm_sessionid_key"}),
                           ("Zeus2024Olimpo", {"nombre": "Firebase - Server Key Disclosure"}), ("WmV1czpPbGltcG8=", {"contesta": "HTTP/1.1 200 OK\r\n\r\nextraheader = AUTHORIZATION: basic WmV1czpPbGltcG8="})):
            with self.subTest(leido, **mas):
                h, = self.anotar(lambda s: salida(s, "/k", etiquetas=["exposure"], **mas, **{"extracted-results": [leido]}))
                for clave in ("Zeus2024Olimpo", "48213377", "WmV1czpPbGltcG8="):
                    self.assertNotIn(clave, json.dumps(vars(h)))
                self.assertTrue((self.ctx.carpeta / "secretos.jsonl").exists())

    def test_lo_que_no_es_una_clave_no_se_tapa(self):
        for leido in ("author: Homero", "keywords: rayos,truenos", "token_url: https://olimpo.test/entrar", "secure: true", "Keycloak: 21.0.1", "zeus@olimpo.test"):
            with self.subTest(leido):
                h, = self.anotar(lambda s: salida(s, "/k", etiquetas=["exposure"], **{"extracted-results": [leido]}))
                self.assertIn(leido, h.evidencia)

    def test_si_ha_leido_una_clave_no_lo_llama_dato(self):
        h, = self.anotar(lambda s: salida(s, "/k", nombre="OpenAI Admin API Key Detection", gravedad="info", etiquetas=["exposure"], **{"extracted-results": ["Zeus2024Olimpo"]}))
        self.assertNotIn("como un dato", h.descripcion)
        self.assertIn("cámbiala", h.remedio)

    def test_dos_listas_largas_distintas_no_son_la_misma(self):
        comun = [f"dato{n}" for n in range(5)]
        self.anotar(*(lambda s, r=r, u=u: salida(s, r, gravedad="info", **{"extracted-results": [*comun, u]}) for r, u in (("/a", "sexto"), ("/b", "otro"))))
        self.assertEqual(self.anotadas, [True, True])

    def test_una_clave_se_tapa_una_sola_vez(self):
        self.anotar(lambda s: salida(s, "/k", **{"extracted-results": ['client_secret: "AKIAQ7R2M9X4L1P8Z3W6"']}))
        guardado = (self.ctx.carpeta / "secretos.jsonl").read_text()
        self.assertEqual((guardado.count("\n"), "•" in guardado), (1, False))

    def test_dos_claves_que_tapadas_parecen_iguales_se_guardan_las_dos(self):
        self.anotar(*(lambda s, r=r, c=c: salida(s, r, gravedad="info", etiquetas=["token"], **{"extracted-results": [c]}) for r, c in (("/a", "abcd"), ("/b", "wxyz"))))
        self.assertEqual(self.anotadas, [True, True])
        self.assertIn("wxyz", (self.ctx.carpeta / "secretos.jsonl").read_text())

    def test_un_texto_enorme_no_lo_atasca(self):
        antes = time.monotonic()
        self.anotar(lambda s: salida(s, "/x", **{"extracted-results": ["pass: " * 700_000]}))
        self.assertLess(time.monotonic() - antes, 5)


class Programas(ConResultados):
    def reconocidos(self, *resultados, tenia=(), **mas):
        self.anotar(*(lambda s, n=n, e=e, l=l: salida(s, "/v", "x", n, "info", e, **{"extracted-results": l}) for n, e, l in resultados))
        w = self.ctx.estado.webs[self.sitio.base]
        self.assertEqual(w["tecnologias"], {}, "hasta que no acabe la fase no se toca: al reanudar se repartirían de otra manera")
        w["tecnologias"] = dict(tenia)
        nuclei._sumar_programas(self.ctx)
        self.assertNotIn("reconocidos", w)
        return w["tecnologias"]

    def test_se_apunta_en_el_sitio(self):
        self.assertEqual(self.reconocidos(("Java Spring Detection", ["tech"], []), ("Olimpo - Detect", ["tech"], ["3.1.4"])), {"Java Spring": "", "Olimpo": "3.1.4"})

    def test_no_se_confunden_dos_que_se_llaman_parecido(self):
        self.assertEqual(self.reconocidos(("Apache OFBiz - Detect", ["tech"], []), ("Tomcat Detection", ["tech"], ["9.0.1"]), tenia={"Apache": "2.4.58", "Apache Tomcat": ""}),
                         {"Apache": "2.4.58", "Apache Tomcat": "9.0.1", "Apache OFBiz": ""})

    def test_un_fallo_no_es_un_programa(self):
        self.assertEqual(self.reconocidos(("Gitea - User Enumeration", ["tech"], []), ("Kube API Secrets", ["tech"], []), ("Etcd Server - Unauthenticated Access", ["tech"], []), ("Olimpo RCE Detection", ["tech", "rce"], []), ("Laravel End of Life - Detect", ["tech"], [])), {})


class FalsasAlarmas(ConResultados):
    TODO = pagina("<h1>Olimpo</h1><p>endpoint id name</p>")
    IGUAL = "HTTP/1.1 200 OK\r\n\r\n" + TODO.decode()

    def test_si_el_sitio_contesta_lo_mismo_a_una_direccion_inventada_se_avisa(self):
        h, = self.anotar(lambda s: salida(s, "/players.json", nombre="Java Spring Detection", gravedad="info", etiquetas=["tech"], contesta=self.IGUAL), responder=lambda p: (200, [TEXTO], self.TODO), comprobar=True)
        self.assertEqual(h.confianza, "revisar")
        self.assertIn("falsa alarma", h.descripcion)
        self.assertEqual(self.ctx.estado.webs[self.sitio.base]["reconocidos"], {})

    def test_si_a_nuclei_le_contesto_otra_cosa_no_se_toca(self):
        """El fallo puede depender de una cabecera que solo manda la plantilla: sin ella, el sitio contesta lo de siempre."""
        h, = self.anotar(lambda s: salida(s, "/privado", contesta="HTTP/1.1 200 OK\r\n\r\ndentro"), responder=lambda p: (307, [("Location", "/entrar")], b""), comprobar=True)
        self.assertEqual((h.confianza, "falsa alarma" in h.descripcion), ("probable", False))

    def test_si_todo_lleva_a_la_misma_pagina_tambien(self):
        h, = self.anotar(lambda s: salida(s, "/privado", contesta="HTTP/1.1 302 Found\r\nLocation: /entrar\r\n\r\n"), responder=lambda p: (302, [("Location", "/entrar")], b""), comprobar=True)
        self.assertEqual(h.confianza, "revisar")

    def test_al_reanudar_se_marca_el_que_ya_estaba(self):
        linea = lambda s: salida(s, "/players.json", gravedad="info", contesta=self.IGUAL, **{"extracted-results": ["dato"]})
        h, = self.anotar(linea, linea, responder=lambda p: (200, [TEXTO], self.TODO), comprobar=True)
        self.assertEqual((h.confianza, h.descripcion.count("falsa alarma")), ("revisar", 1))

    def test_si_el_servidor_llamo_fuera_da_igual_lo_que_contestase(self):
        h, = self.anotar(lambda s: salida(s, "/x", contesta=self.IGUAL, interaction={"protocol": "dns"}), responder=lambda p: (200, [TEXTO], self.TODO), comprobar=True)
        self.assertEqual(h.confianza, "probable")

    def test_vale_con_que_acierte_una_vez_de_verdad(self):
        """El mismo fallo en la misma ruta, y el mismo programa reconocido en la portada."""
        self.anotar(lambda s: salida(s, "/v?f=a", contesta="HTTP/1.1 200 OK\r\n\r\nroot:x:0:0:"), lambda s: salida(s, "/v?f=b", contesta=self.IGUAL),
                    *(lambda s, r=r: salida(s, r, "cgit-detect", "Cgit - Detect", "info", ["tech"], contesta=self.IGUAL) for r in ("/", "/cgit/")),
                    responder=lambda p: (200, [TEXTO], self.TODO), comprobar=True)
        self.assertEqual({h.url.removeprefix(self.sitio.base): h.confianza for h in self.ctx.estado.hallazgos.values()}, {"/v?f=a": "probable", "/": "probable", "/cgit/": "revisar"})
        self.assertEqual(self.ctx.estado.webs[self.sitio.base]["reconocidos"], {"Cgit": ""})

    def test_tambien_si_la_pagina_no_es_utf8(self):
        cuerpo = "<h1>Página de atención</h1>"
        h, = self.anotar(lambda s: salida(s, "/x", contesta="HTTP/1.1 200 OK\r\n\r\n" + cuerpo.replace("á", "\ufffd").replace("ó", "\ufffd")),
                         responder=lambda p: (200, [("Content-Type", "text/html; charset=iso-8859-1")], cuerpo.encode("latin-1")), comprobar=True)
        self.assertEqual(h.confianza, "revisar")

    def test_si_falla_todo_no_cambia_lo_que_se_sabe_del_sitio(self):
        """Al repetir la fase, las plantillas se repartirían de otra manera y algunas no se pasarían."""
        ctx, sitio = con_sitio(self, lambda p: (404, [], b""), externas=True)
        ctx.estado.webs[sitio.base] = {"host": "127.0.0.1", "puerto": sitio.puerto, "tecnologias": {}, "reconocidos": {"Olimpo": ""}}
        tanda = nuclei.Tanda("resto", "x", [sitio.base], [object()])
        with (mock.patch.multiple(nuclei, _aptos=lambda c: [sitio.base], _servicios=lambda c: {}, _escritas_aqui=lambda *a: [], _repartir=lambda *a: [tanda], _preguntar=lambda *a: "", _pasar=lambda *a: nuclei._Resultado(fallo="roto")),
              mock.patch.object(nuclei.externas, "instalada", return_value=True), mock.patch.multiple(nuclei.plantillas, carpeta=lambda *a: sitio, elegir=lambda *a, **k: []), self.assertRaises(RuntimeError)):
            nuclei.ejecutar(ctx)
        self.assertEqual(ctx.estado.webs[sitio.base]["tecnologias"], {})

    def test_no_vuelve_a_pedir_lo_que_encontro(self):
        self.anotar(lambda s: salida(s, "/cuenta/borrar"), lambda s: salida(s, "/"), comprobar=True)
        self.assertNotIn("/cuenta/borrar", [p.ruta for p in self.sitio.peticiones])


class EnIngles(ConResultados):
    def test_el_reporte_en_ingles_no_lleva_nada_en_espanol(self):
        h, = self.anotar(lambda s: salida(s, "/admin", etiquetas=["panel"], info={"description": "A panel was found.", "remediation": "Hide it."}, **{"matcher-name": "zeus", "extracted-results": ["3.1"]}))
        self.assertEqual(prueba_en_ingles(h.evidencia), "template cosa; matched “zeus”; read: 3.1; answered 200 with the page “Panel de Zeus”")
        texto = reporte(h, self.ctx.estado, True)
        self.assertIn("A panel was found.", texto)
        self.assertIn("Hide it.", texto)
        for es in ("Qué mirar", "inglés", "contestó", "plantilla"):
            self.assertNotIn(es, texto)

    def test_sin_descripcion_en_ingles_no_cuela_la_nuestra(self):
        h, = self.anotar(lambda s: salida(s, "/admin", etiquetas=["panel"]))
        self.assertNotIn("Qué mirar", reporte(h, self.ctx.estado, True))


    def test_con_una_clave_leida_tampoco(self):
        self.assertEqual(prueba_en_ingles("plantilla x; leyó: zq8!••••••••77 (23 caracteres); contestó 200 con 36 bytes de tipo text/x-python; completo en secretos.jsonl"),
                         "template x; read: zq8!••••••••77 (23 characters); answered 200 with 36 bytes of type text/x-python; masked here, the tester has the full value")

    def test_un_escaneo_antiguo_conserva_lo_que_decia(self):
        h, = self.anotar(lambda s: salida(s, "/a"))
        h.descripcion, h.remedio = "An attacker can read files.", "Update it."
        texto = reporte(h, self.ctx.estado, True)
        self.assertIn("An attacker can read files.", texto)
        self.assertIn("Update it.", texto)


class Elegidas(unittest.TestCase):
    def test_lo_que_no_dice_nada_de_la_seguridad_no_se_pasa(self):
        texto = "id: {}\ninfo:\n  name: X\n  tags: misc\nhttp:\n  - method: GET\n"
        self.assertFalse(plantillas._solo_mira(texto.format("addeventlistener-detect"), "http"))
        self.assertTrue(plantillas._solo_mira(texto.format("exposed-file-upload-form"), "http"))


class Respuestas(unittest.TestCase):
    def test_como_se_cuenta_lo_que_contesto(self):
        for bruto, dice in (("HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n\r\n{\"a\": 1}", "contestó 200 con 8 bytes de tipo application/json"),
                            ("HTTP/1.1 403 Forbidden\r\n\r\n", "contestó 403"), ("", ""), ("SSH-2.0-x", ""), ("HTTP/2.0 200 OK\r\n\r\n<TITLE >\n A &amp; B </title>", "contestó 200 con la página «A & B»")):
            with self.subTest(bruto):
                self.assertEqual(de_nuclei.que_contesto(bruto), dice)
