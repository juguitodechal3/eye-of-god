import copy
import os
import re
import shutil
import socket
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

from ojodedios import red
from ojodedios.fases import dns, pasivo, puertos, rastreo, web
from ojodedios.fuentes import ErrorFuente
from tests.laboratorio import ServidorDNS, ServidorHTTP
from tests.objetivo import CLAVE_STRIPE, TEXTO, ZONA, Objetivo, contexto, pagina


def falsas_fuentes(*_, **__):
    """Internet de mentira: crt.sh y anubis responden, el resto está caído."""
    def bajar(url, datos=None):
        if "crt.sh" in url:
            nombres = "\\n".join(f"{n}.ojo.test" for n in ("tienda", "dev", "segura", "trampa", "paginas", "nube", "interno", "tls", "blog",
                                                          "a.comodin", "clon1", "clon2", "clon3", "clon4", "caducado"))
            return f'[{{"name_value": "{nombres}", "common_name": "ojo.test"}}]'
        if "anubisdb" in url:
            return '["tienda.ojo.test"]'
        raise ErrorFuente("HTTP 503")
    return bajar


class Recon(unittest.TestCase):
    """Un solo recorrido completo; cada prueba mira una consecuencia distinta."""

    @classmethod
    def setUpClass(cls):
        cls.o = o = Objetivo()
        cls.addClassCleanup(o.cerrar)
        cls.ctx = contexto(cls, o)
        with mock.patch.object(pasivo, "Descargador", falsas_fuentes):
            cls.resumen_pasivo = pasivo.ejecutar(cls.ctx)
        cls.trafico_pasivo = len(o.peticiones) + len(o.dns.consultas)
        cls.pasivos = copy.deepcopy(cls.ctx.estado.subdominios)
        for fase in (dns, puertos, web, rastreo):
            fase.ejecutar(cls.ctx)
        cls.e = cls.ctx.estado
        cls.tipos = {(h.tipo, h.activo) for h in cls.e.hallazgos.values()}

    addCleanup = classmethod(lambda cls, *a: cls.addClassCleanup(*a))

    # pasivo
    def test_las_fuentes_publicas_no_generan_trafico_al_objetivo(self):
        self.assertEqual(self.trafico_pasivo, 0)

    def test_guarda_de_que_fuentes_salio_cada_nombre(self):
        self.assertEqual(self.pasivos["tienda.ojo.test"]["fuentes"], ["anubis", "crt.sh"])

    def test_lo_excluido_no_entra_en_el_inventario(self):
        self.assertNotIn("blog.ojo.test", self.e.subdominios)

    def test_confiesa_las_fuentes_caidas(self):
        self.assertTrue(any("wayback" in n and "HTTP 503" in n for n in self.e.notas))

    # dns
    def test_resuelve_y_descubre_por_fuerza_bruta(self):
        self.assertEqual(self.e.subdominios["api.ojo.test"]["ips"], ["127.0.0.1"])
        self.assertIn("diccionario", self.e.subdominios["api.ojo.test"]["fuentes"])

    def test_descubre_permutaciones_de_lo_encontrado(self):
        self.assertIn("dev-api.ojo.test", self.e.subdominios)

    def test_marca_los_nombres_que_no_resuelven(self):
        self.assertEqual(self.e.subdominios["caducado.ojo.test"]["ips"], [])

    def test_el_comodin_no_llena_el_inventario_de_nombres_inventados(self):
        self.assertEqual([n for n in self.e.subdominios if "comodin" in n], ["a.comodin.ojo.test"])
        self.assertTrue(self.e.subdominios["a.comodin.ojo.test"]["comodin"])

    def test_cname_colgante_hacia_un_servicio_reclamable(self):
        h = next(h for h in self.e.hallazgos.values() if h.activo == "nube.ojo.test")
        self.assertEqual((h.tipo, h.severidad), ("toma-de-subdominio", "alta"))
        self.assertIn("desaparecida.azurewebsites.net", h.evidencia)

    def test_avisa_de_dns_publico_con_ip_interna(self):
        self.assertIn(("dns-interno", "interno.ojo.test"), self.tipos)

    def test_dominio_sin_spf_ni_dmarc(self):
        self.assertIn(("correo-suplantable", "ojo.test"), self.tipos)

    # puertos y web
    def test_puertos_abiertos_permitidos_por_el_alcance(self):
        self.assertEqual(set(self.e.ips["127.0.0.1"]["puertos"]), {str(self.o.http.puerto), str(self.o.https.puerto)})

    def test_inventario_web(self):
        w = self.e.webs[self.o.url("tienda")]
        self.assertEqual((w["estado"], w["titulo"], w["tecnologias"]["Apache"]), (200, "Tienda", "2.4.49"))
        self.assertIsInstance(w["favicon"], int)
        self.assertEqual(self.e.webs[self.o.url("tls", tls=True)]["certificado"]["problema"], "autofirmado")

    def test_descubre_nombres_en_los_certificados_y_los_visita(self):
        self.assertIn("certificado", self.e.subdominios["oculto.ojo.test"]["fuentes"])
        self.assertIn(self.o.url("oculto", tls=True), self.e.webs)
        self.assertNotIn("otra-empresa.test", self.e.subdominios)

    def test_agrupa_los_sitios_identicos(self):
        clones = [self.e.webs[self.o.url(f"clon{i}")].get("clon_de") for i in range(1, 5)]
        self.assertEqual(clones.count(None), 1)

    def test_no_agrupa_paginas_de_error_iguales(self):
        self.assertIsNone(self.e.webs[self.o.url("ns1")].get("clon_de"))

    # rastreo
    def test_urls_desde_enlaces_robots_mapa_y_javascript(self):
        for ruta in ("/entrar", "/privado/", "/desde-el-mapa"):
            self.assertIn(f"http://ojo.test:{self.o.http.puerto}{ruta}", self.e.urls)
        self.assertIn(self.o.url("tienda", "/api/v2/interno?debug=1"), self.e.urls)

    def test_parametros_y_formularios(self):
        claves = {(p["nombre"], tuple(p["clases"])) for p in self.e.parametros.values()}
        self.assertTrue(any(n == "archivo" and "lfi" in c for n, c in claves))
        self.assertTrue(any(f["fichero"] for f in self.e.formularios))

    def test_secreto_en_javascript_enmascarado_en_el_informe_y_completo_en_fichero_privado(self):
        h = next(h for h in self.e.hallazgos.values() if h.tipo == "secreto-expuesto")
        self.assertIn("Stripe", h.titulo)
        self.assertNotIn(CLAVE_STRIPE, str(h))
        fichero = self.ctx.carpeta / "secretos.jsonl"
        self.assertIn(CLAVE_STRIPE, fichero.read_text())
        self.assertEqual(fichero.stat().st_mode & 0o777, 0o600)

    def test_mapa_de_fuentes_expuesto(self):
        self.assertIn(("mapa-de-fuentes", self.o.url("tienda")), self.tipos)

    # alcance y buenas maneras
    def test_nada_sale_del_alcance(self):
        self.assertEqual(self.o.ajeno.peticiones, [])
        self.assertEqual([p for p in self.o.peticiones if p.host in ("blog.ojo.test", "interno.ojo.test", "otra-empresa.test")], [])
        self.assertEqual([p for p in self.o.peticiones if "borrar" in p.ruta], [])

    def test_no_repite_peticiones_de_preparacion(self):
        pedidas = [(p.host, p.origen_puerto) for p in self.o.peticiones if p.ruta == "/robots.txt"]
        self.assertEqual(len(pedidas), len(set(pedidas)))

    def test_no_pulsa_enlaces_que_cambian_cosas_ni_envia_formularios(self):
        self.assertEqual([p for p in self.o.peticiones if p.ruta in ("/salir", "/sesion", "/subir")], [])
        self.assertEqual({p.metodo for p in self.o.peticiones}, {"GET"})


class Clones(unittest.TestCase):
    def agrupar(self, *sitios):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o)
        for base, host, puerto, huella in sitios:
            ctx.estado.webs[base] = {"host": host, "puerto": puerto, "esquema": base.split(":")[0], "estado": 404, "tamano": 90, "titulo": "404", "huella": huella, "redirige": ""}
        web._agrupar_clones(ctx)
        return {b: w.get("clon_de") for b, w in ctx.estado.webs.items()}

    def test_un_servicio_que_contesta_igual_a_todos_los_nombres_se_analiza_una_vez(self):
        """Una API en otro puerto no mira por qué nombre la llaman: con cinco nombres no son cinco sitios."""
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o)
        for host, puerto, estado, tamano, ip in (("10.0.0.7", 8081, 200, 357, "10.0.0.7"), ("a.htb", 8081, 200, 357, "10.0.0.7"), ("b.htb", 8081, 200, 357, "10.0.0.7"),
                                                 ("a.htb", 9000, 200, 357, "10.0.0.7"), ("c.htb", 8081, 200, 357, "10.0.0.8"),
                                                 ("a.htb", 80, 404, 357, "10.0.0.7"), ("b.htb", 80, 404, 357, "10.0.0.7"), ("a.htb", 81, 200, 2, "10.0.0.7"), ("b.htb", 81, 200, 2, "10.0.0.7")):
            ctx.estado.webs[f"http://{host}:{puerto}"] = {"host": host, "puerto": puerto, "esquema": "http", "estado": estado, "tamano": tamano, "titulo": "", "huella": "x", "redirige": "", "ip": ip}
        web._agrupar_clones(ctx)
        self.assertEqual({b: w["clon_de"] for b, w in ctx.estado.webs.items() if w.get("clon_de")},
                         {"http://a.htb:8081": "http://10.0.0.7:8081", "http://b.htb:8081": "http://10.0.0.7:8081"})

    def test_la_misma_pagina_en_80_y_443_del_mismo_host_se_analiza_una_vez(self):
        self.assertEqual(self.agrupar(("http://a.ojo.test", "a.ojo.test", 80, 1), ("https://a.ojo.test", "a.ojo.test", 443, 1)),
                         {"http://a.ojo.test": "https://a.ojo.test", "https://a.ojo.test": None})

    def test_si_son_distintas_o_de_otro_host_o_puerto_se_analizan_todas(self):
        sitios = [("http://a.ojo.test", "a.ojo.test", 80, 1), ("https://a.ojo.test", "a.ojo.test", 443, 2), ("https://b.ojo.test", "b.ojo.test", 443, 1), ("http://a.ojo.test:8080", "a.ojo.test", 8080, 1)]
        self.assertEqual(set(self.agrupar(*sitios).values()), {None})


class CodigoOfuscado(unittest.TestCase):
    def rastrear(self, codigo):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        partes = {"/": (200, [TEXTO], pagina("<script src='/app.js'></script>")), "/app.js": (200, [("Content-Type", "application/javascript")], codigo.encode())}
        sitio = ServidorHTTP(lambda p: partes.get(p.ruta, (404, [], b"")))
        self.addCleanup(sitio.cerrar)
        ctx = contexto(self, o, alcance=f"http://127.0.0.1:{sitio.puerto}")
        web.ejecutar(ctx)
        rastreo.ejecutar(ctx)
        base = f"http://127.0.0.1:{sitio.puerto}"
        return {u.removeprefix(base) for u in ctx.estado.urls}, [n for n in ctx.estado.notas if f"{base}/app.js" in n]

    def test_dice_que_no_puede_leerlo_y_no_inventa_rutas(self):
        sopa = "".join(f"var _0x{n:06x}=_0x{n + 1:06x}(0x{n:x},'v2/dGfZdISkb');" for n in range(0x10000, 0x10030))
        urls, notas = self.rastrear(sopa)
        self.assertEqual((urls, len(notas)), ({"/app.js"}, 1))
        self.assertIn("ofuscado", notas[0])

    def test_del_normal_no_dice_nada(self):
        self.assertEqual(self.rastrear("fetch('/api/clientes')"), ({"/app.js", "/api/clientes"}, []))


class VersionPublicada(unittest.TestCase):
    """Algunas aplicaciones callan su versión en la portada, pero se la dicen a cualquiera en otra ruta."""

    def mirar(self, titulo, respuesta, exclusion=""):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        sitio = ServidorHTTP(lambda p: {"/": (200, [TEXTO], pagina("", titulo)), "/api/version": respuesta}.get(p.ruta, (404, [], b"")))
        self.addCleanup(sitio.cerrar)
        ctx = contexto(self, o, alcance=f"http://127.0.0.1:{sitio.puerto}\n{exclusion}")
        web.ejecutar(ctx)
        return ctx.estado.webs[f"http://127.0.0.1:{sitio.puerto}"]["tecnologias"], "/api/version" in [p.ruta for p in sitio.peticiones]

    def test_se_pregunta_donde_la_dice(self):
        self.assertEqual(self.mirar("marimo", (200, [("Content-Type", "text/plain")], b"0.20.4\n")), ({"marimo": "0.20.4"}, True))

    def test_si_contesta_otra_cosa_se_queda_sin_version(self):
        for respuesta in ((200, [TEXTO], pagina("1.2.3")), (401, [("Content-Type", "text/plain")], b"0.20.4"), (200, [("Content-Type", "text/plain")], b"tienes 1.2.3 avisos")):
            with self.subTest(respuesta):
                self.assertEqual(self.mirar("marimo", respuesta)[0], {"marimo": ""})

    def test_solo_se_pregunta_a_quien_la_usa_y_si_el_alcance_lo_permite(self):
        version = (200, [("Content-Type", "text/plain")], b"0.20.4")
        self.assertEqual(self.mirar("Tienda", version), ({}, False))
        self.assertEqual(self.mirar("marimo", version, "!127.0.0.1/api"), ({"marimo": ""}, False))


class SinMirarPuertos(unittest.TestCase):
    """Con --solo web o --sin puertos nadie ha dicho qué tiene abierto una IP del alcance."""

    def test_se_prueban_sus_puertos_web_habituales_y_los_declarados(self):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o, alcance=f"http://127.0.0.1:{o.http.puerto}")
        web.ejecutar(ctx)
        self.assertIn(f"http://127.0.0.1:{o.http.puerto}", ctx.estado.webs)
        ctx = contexto(self, o, alcance="10.0.0.0/30\n!10.0.0.1")
        self.assertEqual({h for h, _ in web._objetivos(ctx)}, {"10.0.0.0", "10.0.0.2", "10.0.0.3"})
        self.assertEqual({p for _, p in web._objetivos(ctx)}, {80, 443})

    def test_no_se_repasa_lo_que_la_fase_de_puertos_dio_por_cerrado(self):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o, alcance="10.0.0.0/30")
        ctx.estado.fases["puertos"] = {"estado": "hecha"}
        self.assertEqual(web._objetivos(ctx), [])

    def test_un_rango_grande_se_recorta_y_se_dice(self):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o, alcance="10.0.0.0/22")
        self.assertEqual(len(web._objetivos(ctx)), 256 * 2)
        self.assertTrue(any("256" in n and "puertos" in n for n in ctx.estado.notas))


class NombresInternos(unittest.TestCase):
    def test_no_se_le_cuentan_a_nadie_de_fuera(self):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o, alcance="panel.lab.htb\n*.corp.local\ndc01\nojo.test\n127.0.0.1")
        preguntas = []

        def fuentes(**_):
            return lambda url, *_: preguntas.append(url) or "[]"
        with mock.patch.object(pasivo, "Descargador", fuentes):
            pasivo.ejecutar(ctx)
        self.assertTrue(preguntas)
        self.assertEqual([u for u in preguntas if re.search("lab|corp|dc01", u)], [])
        self.assertLessEqual({"panel.lab.htb", "dc01"}, set(ctx.estado.subdominios))  # pero sí se miran


class ConSubfinder(unittest.TestCase):
    """Un subfinder de mentira con el formato JSON que documenta el de verdad."""

    def recorrer(self, guion):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o, externas=True, alcance="*.ojo.test\n!blog.ojo.test")
        falso = ctx.carpeta / "subfinder"
        falso.write_text(f"#!/bin/sh\nprintf '%s\\n' \"$@\" > {ctx.carpeta}/args\n{guion}\n")
        falso.chmod(0o700)
        with mock.patch.dict(os.environ, {"PATH": f"{ctx.carpeta}:{os.environ['PATH']}"}), mock.patch.object(pasivo, "Descargador", falsas_fuentes):
            pasivo.ejecutar(ctx)
        return ctx

    def test_suma_sus_nombres_y_descarta_los_que_no_tocan(self):
        nombres = ("secreta.ojo.test", "blog.ojo.test", "ajeno.test")
        ctx = self.recorrer("echo basura\n" + "\n".join(f"""echo '{{"host":"{n}","input":"ojo.test","source":"x"}}'""" for n in nombres))
        self.assertEqual(ctx.estado.subdominios["secreta.ojo.test"]["fuentes"], ["subfinder"])
        self.assertFalse({"blog.ojo.test", "ajeno.test"} & set(ctx.estado.subdominios))
        self.assertIn("ojo.test", (ctx.carpeta / "args").read_text().split("\n"))

    def test_si_falla_se_dice(self):
        ctx = self.recorrer("echo 'sin configurar' >&2; exit 1")
        self.assertTrue(any("subfinder" in n and "sin configurar" in n for n in ctx.estado.notas))


class Transferencia(unittest.TestCase):
    def test_axfr_abierto_es_un_hallazgo_y_aporta_nombres(self):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o, alcance="ojo.test\n*.ojo.test\n127.0.0.1\n!blog.ojo.test")
        nombres = dns.probar_transferencia(ctx, "ojo.test", ["ns1.ojo.test"], puerto=o.dns.puerto)
        self.assertIn("paginas.ojo.test", nombres)
        self.assertNotIn("blog.ojo.test", nombres)
        h = next(iter(ctx.estado.hallazgos.values()))
        self.assertEqual((h.tipo, h.confianza), ("transferencia-de-zona", "confirmada"))

    def test_no_contacta_servidores_de_nombres_fuera_del_alcance(self):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o, alcance="ojo.test\n127.0.0.1")
        with ServidorDNS(ZONA, axfr=True) as ajeno:
            self.assertEqual(dns.probar_transferencia(ctx, "ojo.test", ["ns1.ojo.test"], puerto=ajeno.puerto), set())
            self.assertEqual(ajeno.consultas, [])


class ConNmap(unittest.TestCase):
    # Recorte de una salida real de nmap 7.99 -sV -oX.
    XML = '''<?xml version="1.0"?><nmaprun><host><ports>
        <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="9.6p1" method="probed" conf="10"><cpe>cpe:/o:linux:linux_kernel</cpe><cpe>cpe:/a:openbsd:openssh:9.6p1</cpe></service></port>
        <port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="http" product="nginx" version="1.24.0" tunnel="ssl" method="probed" conf="10"/></port>
        <port protocol="tcp" portid="81"><state state="closed" reason="conn-refused"/><service name="hosts2-ns" method="table" conf="3"/></port>
        </ports></host></nmaprun>'''

    def test_lee_servicio_producto_y_version(self):
        self.assertEqual(puertos.leer_nmap(self.XML), {
            "22": {"servicio": "ssh", "producto": "OpenSSH", "version": "9.6p1", "cpe": "openbsd:openssh"},
            "443": {"servicio": "https", "producto": "nginx", "version": "1.24.0", "cpe": ""}})

    def test_salida_cortada_no_lanza(self):
        self.assertEqual(puertos.leer_nmap(self.XML[:200]), {})

    def test_lo_que_cuentan_los_guiones_de_nmap(self):
        xml = """<nmaprun><host><ports><port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server"/>
            <script id="rdp-ntlm-info" output="&#10;  DNS_Computer_Name: DC01.olimpo.htb"/><script id="vacio" output=" "/></port>
            <port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port></ports>
            <hostscript><script id="smb2-time" output="&#10;  date: 2026-12-30"/></hostscript></host></nmaprun>"""
        leido = puertos.leer_nmap(xml)
        self.assertEqual(leido["3389"]["detalles"], {"rdp-ntlm-info": "DNS_Computer_Name: DC01.olimpo.htb"})
        self.assertEqual(leido["445"]["detalles"], {"smb2-time": "date: 2026-12-30"})  # los del equipo van con el puerto que los cuenta

    def test_un_guion_que_dice_vulnerable_es_un_hallazgo(self):
        dicho = "VULNERABLE:\n  Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)\n    State: VULNERABLE\n    IDs:  CVE:CVE-2017-0143\n    Risk factor: HIGH"
        h = puertos.fallo_de_nmap("smb-vuln-ms17-010", dicho, "10.0.0.1", 445)
        self.assertEqual((h.severidad, "MS17-010" in h.titulo, h.referencias), ("critica", True, ["https://nvd.nist.gov/vuln/detail/CVE-2017-0143"]))
        self.assertIsNone(puertos.fallo_de_nmap("ssl-heartbleed", "NOT VULNERABLE:\n  The Heartbleed Bug\n    State: NOT VULNERABLE", "10.0.0.1", 443))

    def test_los_guiones_que_se_piden_existen_y_no_hacen_dano(self):
        guiones = puertos.guiones()
        if not guiones:
            self.skipTest("nmap no está instalado")
        base = Path("/usr/share/nmap/scripts/script.db").read_text()
        for guion in guiones:
            with self.subTest(guion):
                linea = next(l for l in base.splitlines() if f'"{guion}.nse"' in l)
                self.assertNotRegex(linea, '"(?:dos|brute|exploit|intrusive|malware)"')

    @unittest.skipUnless(shutil.which("nmap"), "nmap no está instalado")
    def test_nmap_de_verdad_identifica_el_servidor_web(self):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o, externas=True, alcance=f"127.0.0.1:{o.http.puerto}")
        puertos.ejecutar(ctx)
        self.assertIn("http", ctx.estado.ips["127.0.0.1"]["puertos"][str(o.http.puerto)]["servicio"])

    @unittest.skipUnless(shutil.which("nmap"), "nmap no está instalado")
    def test_nmap_no_pide_la_portada_de_un_sitio_del_que_solo_se_autoriza_una_ruta(self):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o, externas=True, alcance=f"http://127.0.0.1:{o.http.puerto}/app/*")
        puertos.ejecutar(ctx)
        self.assertEqual(list(ctx.estado.ips["127.0.0.1"]["puertos"]), [str(o.http.puerto)])
        self.assertEqual(o.peticiones, [])


class TuHosts(unittest.TestCase):
    def test_los_nombres_del_alcance_que_tu_equipo_conoce_entran_en_el_inventario(self):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o, alcance="*.ojo.test\n127.0.0.1", hosts={
            "nb-1be3.ojo.test": ["127.0.0.1"], "bloqueado.ojo.test": ["0.0.0.0"], "otra-empresa.test": ["198.51.100.7"]})
        dns.ejecutar(ctx)
        self.assertEqual(ctx.estado.subdominios["nb-1be3.ojo.test"]["ips"], ["127.0.0.1"])
        self.assertFalse({"bloqueado.ojo.test", "otra-empresa.test"} & set(ctx.estado.subdominios))


class ZonaDudosa(unittest.TestCase):
    def revisar(self, zona, **servidor):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        with ServidorDNS(ZONA, **servidor) as nombres:
            ctx = contexto(self, o, alcance=f"{zona}\n*.{zona}", resolvers=[nombres.direccion])
            ctx.resolutor.tiempo, ctx.resolutor.intentos = 0.05, 1
            dns._revisar_zona(ctx, zona)
        return ctx.estado

    def test_un_dominio_que_no_existe_es_una_errata_y_no_un_fallo(self):
        e = self.revisar("no-existe.test")
        self.assertEqual(e.hallazgos, {})
        self.assertRegex(" ".join(e.notas), r"no-existe\.test no existe")

    def test_si_el_dns_calla_no_se_da_por_hecho_que_falte_nada(self):
        e = self.revisar("ojo.test", mudo=True)
        self.assertEqual(e.hallazgos, {})
        self.assertRegex(" ".join(e.notas), r"ojo\.test.*no contestó")


class RedQueAbreSola(unittest.TestCase):
    """Un router con ayuda para FTP, una VPN o un proxy abren puertos en cualquier IP, también en las que no son de nadie."""

    def escuchar(self, direccion, saludos=None):
        """Abre un puerto que saluda según la IP a la que se conecten. Anota en `self.visitas` por cuál entran."""
        escucha = socket.create_server((direccion, 0))
        self.addCleanup(escucha.close)

        def atender():
            while True:
                try:
                    conexion, _ = escucha.accept()
                except OSError:
                    return
                with conexion:
                    destino = conexion.getsockname()[0]
                    self.visitas.append(destino)
                    conexion.sendall((saludos or {}).get(destino, b""))
        threading.Thread(target=atender, daemon=True).start()
        return escucha.getsockname()[1]

    def escanear(self, *abiertos, locales=()):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o, alcance="\n".join(f"127.0.0.1:{p}" for p in abiertos))
        with mock.patch.dict(red.NADIE, {4: "127.0.0.2"}), mock.patch.object(puertos, "LOCALES", locales):
            puertos.ejecutar(ctx)
        return {int(p) for p in ctx.estado.ips["127.0.0.1"]["puertos"]}, " ".join(ctx.estado.notas)

    def setUp(self):
        self.visitas = []

    @unittest.skipUnless(sys.platform == "linux", "necesita la dirección 127.0.0.2")
    def test_solo_cree_un_puerto_asi_si_el_servicio_saluda(self):
        fingido, propio = self.escuchar("0.0.0.0"), self.escuchar("127.0.0.1")
        con_saludo = self.escuchar("0.0.0.0", {"127.0.0.1": b"220 FTP de verdad\r\n"})
        vistos, notas = self.escanear(fingido, propio, con_saludo)
        self.assertEqual(vistos, {propio, con_saludo})
        self.assertRegex(notas, rf"Tu propia red.*\b{fingido}\b")

    @unittest.skipUnless(sys.platform == "linux", "necesita la dirección 127.0.0.2")
    def test_las_ip_de_la_red_local_no_pasan_por_el_router(self):
        abierto = self.escuchar("0.0.0.0")
        vistos, notas = self.escanear(abierto, locales=puertos.LOCALES)
        self.assertEqual(vistos, {abierto})
        self.assertNotIn("Tu propia red", notas)
        self.assertNotIn("127.0.0.2", self.visitas)

    def test_el_mismo_saludo_en_una_ip_de_nadie_tampoco_vale(self):
        vistos = {21: "", 22: "SSH-2.0-OpenSSH_9.6", 25: "220 correo del operador", 80: "", 443: ""}
        de_la_red = {21: "", 25: "220 correo del operador", 80: ""}
        # 80 se queda: la fase web comprueba después si hay alguien.
        self.assertEqual(sorted(puertos._creibles(vistos, de_la_red)), [22, 80, 443])

    def quedan(self, contesta):
        """IPs que siguen en pie tras el sondeo de un rango; `contesta(ip, puerto)` hace de red."""
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o, alcance="198.51.100.0/27")

        def tcp(host, puerto, ip="", tiempo=1.5):
            if contesta(host, puerto):
                return socket.socket()
            raise red.ErrorRed("tiempo")
        ctx.cliente.tcp = tcp
        return list(puertos._descartar_mudas(ctx, puertos.equipos(ctx)))

    def test_un_puerto_que_abre_el_router_no_demuestra_que_haya_un_equipo(self):
        self.assertEqual(self.quedan(lambda ip, puerto: puerto == 21 or (ip, puerto) == ("198.51.100.7", 443)), ["198.51.100.7"])

    def test_si_la_red_lo_abre_todo_no_se_descarta_a_nadie(self):
        self.assertEqual(len(self.quedan(lambda ip, puerto: True)), 32)


class NadieContesta(unittest.TestCase):
    """Una máquina apagada o una VPN caída no pueden pasar por un objetivo sin fallos."""

    def notas(self, contesta):
        """`contesta(ip, puerto)` hace de red: True si abre, False si rechaza y None si calla."""
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o, alcance="198.51.100.7\n198.51.100.8")

        def tcp(host, puerto, ip="", tiempo=1.5):
            if respuesta := contesta(host, puerto):
                return socket.socket()
            raise red.ErrorRed("tiempo" if respuesta is None else "rechazada")
        ctx.cliente.tcp = tcp
        puertos.ejecutar(ctx)
        return " ".join(ctx.estado.notas)

    def test_dice_que_ip_no_dan_senales_de_vida(self):
        self.assertRegex(self.notas(lambda ip, puerto: None), r"198\.51\.100\.7 y 198\.51\.100\.8 no contestan en ninguno de los \d+ puertos")
        self.assertRegex(self.notas(lambda ip, puerto: None if ip.endswith("8") else False), r"(?<!y )198\.51\.100\.8 no contesta en ninguno")

    def test_rechazar_tambien_es_contestar(self):
        self.assertNotIn("no contesta", self.notas(lambda ip, puerto: False))

    def test_un_puerto_que_abre_el_router_no_es_una_senal_de_vida(self):
        self.assertIn("198.51.100.7 y 198.51.100.8 no contestan", self.notas(lambda ip, puerto: True if puerto == 21 else None))


class Servicios(unittest.TestCase):
    def servidor(self, dialogo):
        """Servidor TCP que contesta según un diccionario {lo que recibe: lo que responde}."""
        escucha = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(escucha.close)

        def atender():
            while True:
                try:
                    conexion, _ = escucha.accept()
                except OSError:
                    return
                with conexion:
                    if b"" in dialogo:
                        conexion.sendall(dialogo[b""])
                    try:
                        while datos := conexion.recv(1000):
                            conexion.sendall(dialogo.get(datos, b"-ERR\r\n"))
                    except OSError:
                        pass
        threading.Thread(target=atender, daemon=True).start()
        return escucha.getsockname()[1]

    def probar(self, servicio, dialogo):
        o = Objetivo()
        self.addCleanup(o.cerrar)
        ctx = contexto(self, o, alcance="127.0.0.1")
        puertos.probar_servicio(ctx, "127.0.0.1", self.servidor(dialogo), servicio)
        return [h.tipo for h in ctx.estado.hallazgos.values()]

    def test_redis_sin_clave(self):
        self.assertEqual(self.probar("redis", {b"PING\r\n": b"+PONG\r\n"}), ["servicio-sin-autenticar"])

    def test_redis_con_clave(self):
        self.assertEqual(self.probar("redis", {b"PING\r\n": b"-NOAUTH Authentication required.\r\n"}), [])

    def test_ftp_anonimo(self):
        saludo = {b"": b"220 listo\r\n", b"USER anonymous\r\n": b"331 clave\r\n"}
        self.assertEqual(self.probar("ftp", {**saludo, b"PASS anonymous@\r\n": b"230 dentro\r\n"}), ["servicio-sin-autenticar"])
        self.assertEqual(self.probar("ftp", {**saludo, b"PASS anonymous@\r\n": b"530 no\r\n"}), [])


if __name__ == "__main__":
    unittest.main()
