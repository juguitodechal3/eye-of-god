import base64
import hashlib
import html
import os
import re
import shlex
import unittest
from html.parser import HTMLParser
from importlib import resources
from math import hypot
from pathlib import Path
from unittest import mock
from urllib.parse import unquote

from ojodedios import arte, gustos, informe
from ojodedios.gustos import Gustos
from ojodedios.informe import escribir
from ojodedios.informe.pagina import pagina
from ojodedios.informe.texto import duracion, fecha, markdown, orden_ojo
from ojodedios.modelo import TODO, Estado, Hallazgo, numero
from ojodedios.panteon import DIOSES
from tests.laboratorio import carpeta_temporal

HOSTIL = "\"'><script>alert(1)</script><img src=x onerror=alert(1)>```\n# titulo\u202e"
VACIOS = {"meta", "link", "input"}


class Lector(HTMLParser):
    """Lee la página como un navegador y falla si las etiquetas no casan."""

    def __init__(self, documento):
        super().__init__()
        self.etiquetas, self.abiertas, self.texto, self.scripts = [], [], [], []
        self.feed(documento)
        assert not self.abiertas, self.abiertas

    def handle_starttag(self, etiqueta, atributos):
        self.etiquetas.append((etiqueta, dict(atributos)))
        if etiqueta not in VACIOS:
            self.abiertas.append(etiqueta)

    def handle_endtag(self, etiqueta):
        assert self.abiertas.pop() == etiqueta, etiqueta

    def handle_data(self, datos):
        dentro = self.abiertas[-1] if self.abiertas else ""
        if dentro != "style":
            (self.scripts if dentro == "script" else self.texto).append(datos)

    def todas(self, etiqueta, **atributos):
        return [a for e, a in self.etiquetas if e == etiqueta and all(a.get(k) == v for k, v in atributos.items())]

    @property
    def visible(self):
        return " ".join("".join(self.texto).split())


def estado(t="", n=1):
    """Un estado con todas sus partes rellenas. `t` se cuela en cada texto que controla el objetivo."""
    e = Estado(f"Acme{t}", inicio="2026-12-28T14:05:33+01:00", fin="2026-12-28T15:17:33+01:00", opciones={"modo": "normal"}, peticiones=12345)
    for i in range(n):
        host = f"h{i}.acme.com"
        base = f"https://{host}"
        e.subdominios[host] = {"fuentes": [f"crt.sh{t}"], "ips": ["203.0.113.7"], "cname": [f"destino.test{t}"], "comodin": False}
        e.webs[base] = {"host": host, "puerto": 443, "esquema": "https", "inicio": f"{base}/{t}", "ip": "203.0.113.7", "estado": 200, "titulo": f"Tienda{t}",
                        "tipo": "text/html", "tamano": 10, "ms": 5, "servidor": f"nginx{t}", "tecnologias": {f"PHP{t}": f"8.1{t}"}, "cortafuegos": [], "cdn": [f"Fastly{t}"],
                        "redirige": f"https://otra.test/{t}", "huella": 1, "icono": "", "favicon": -335242539, "certificado": None, "faltan": [], "cubos": [f"cubo.s3.amazonaws.com{t}"]}
    e.ips["203.0.113.7"] = {"nombres": [f"h0.acme.com{t}"], "asn": "64500", "organizacion": f"ACME-AS{t}", "proveedor": f"AWS{t}", "cdn": False,
                            "puertos": {"6379": {"servicio": f"redis{t}", "producto": f"Redis{t}", "version": f"7.0{t}", "saludo": f"hola{t}"}}}
    e.ips["203.0.113.7"] |= {
        "equipo": {"nombre": f"dc01.acme.htb{t}", "dominio": f"acme.htb{t}", "sistema": f"Windows 10{t}", "desfase": 420}, "usuarios": {f"ares{t}": f"Clave temporal: Ol…4!{t}"},
        "carpetas": [{"nombre": f"Backups{t}", "tipo": "SMB", "permiso": "lectura", "comentario": f"Copias{t}"}], "apuntes": {f"SNMP: argumentos{t}": [f"-u svc{t}"]}}
    e.ips["203.0.113.7"]["puertos"]["6379"]["detalles"] = {f"redis-info{t}": f"Role: master{t}\n  Uptime: 3{t}"}
    e.ficheros = [{"donde": f"smb://h0.acme.com/Backups/leeme.txt{t}", "tamano": 5, "fecha": f"ayer{t}", "motivo": ""},
                  {"donde": f"smb://h0.acme.com/Backups/web.config{t}", "tamano": 2048, "fecha": "hoy", "motivo": f"configuración{t}"}]
    e.urls = {f"https://h0.acme.com/a?id=1{t}": ["enlace"]}
    e.parametros = {"GET a id": {"url": f"https://h0.acme.com/a?id=1{t}", "metodo": "GET", "nombre": f"id{t}", "valor": f"1{t}", "clases": ["idor", "sqli"], "origen": "enlace"}}
    e.formularios = [{"pagina": f"https://h0.acme.com/{t}", "accion": f"https://h0.acme.com/subir{t}", "metodo": "POST", "campos": [{"nombre": f"foto{t}", "tipo": "file", "valor": ""}], "fichero": True, "clave": False}]
    e.rutas = [{"url": f"https://h0.acme.com/admin{t}", "estado": 403, "tamano": 5, "titulo": f"Prohibido{t}", "destino": f"/entrar{t}"}]
    e.agregar(Hallazgo("inyeccion-sql", f"Posible inyección SQL{t}", "alta", "probable", "https://h0.acme.com", url=f"https://h0.acme.com/a?id=1{t}", parametro=f"id{t}", descripcion=f"Descripción{t}",
                       evidencia=f"con una comilla{t}", reproducir=f"curl -sk 'https://h0.acme.com/a?id=1'{t}", remedio=f"Usa parámetros{t}", referencias=[f"https://ref.test/{t}", f"javascript:alert(1){t}"]))
    e.agregar(Hallazgo("env-expuesto", "Fichero .env accesible", "critica", "confirmada", "https://h0.acme.com", url="https://h0.acme.com/.env", evidencia="2 variables", reproducir="curl -sk https://h0.acme.com/.env"))
    e.agregar(Hallazgo("cabeceras", "Faltan cabeceras", "info", "confirmada", TODO, evidencia="x", reproducir="curl x"))
    e.fases = {"dns": {"titulo": "Nombres y DNS", "estado": "hecha", "resumen": f"1 nombre{t}", "segundos": 4320.0}}
    e.notas = [f"La fuente wayback no respondió{t}"]
    e.dejado = [{"pagina": f"https://h0.acme.com/contacto{t}", "accion": f"https://h0.acme.com/contacto{t}", "envios": 12, "textos": [f"ojo1a2b{t}"]}]
    return e


class Hostil(unittest.TestCase):
    """El objetivo controla títulos, cabeceras, URLs… y sabe que alguien leerá un informe."""

    @classmethod
    def setUpClass(cls):
        cls.html = pagina(estado(HOSTIL), "/tmp/x")
        cls.lector = Lector(cls.html)

    def test_no_consigue_crear_etiquetas_ni_atributos(self):
        permitidas = {"html", "head", "meta", "title", "link", "style", "script", "body", "a", "nav", "main", "header", "footer", "section", "h1", "h2", "h3", "h4", "p", "ul", "ol", "li", "div", "span", "b",
                      "strong", "small", "code", "pre", "details", "summary", "dl", "dt", "dd", "table", "thead", "tbody", "tr", "th", "td", "button", "input", "label", "fieldset", "legend",
                      "svg", "g", "path", "circle", "text", "figure", "figcaption"}
        self.assertEqual({e for e, _ in self.lector.etiquetas} - permitidas, set())
        self.assertEqual([a for _, a in self.lector.etiquetas if any(n.startswith("on") or n == "style" for n in a)], [])
        self.assertEqual(len(self.lector.todas("script")), 1)
        self.assertNotIn("alert", "".join(self.lector.scripts))

    def test_los_enlaces_solo_llevan_a_webs_o_a_la_propia_pagina(self):
        destinos = [a["href"] for a in self.lector.todas("a")]
        self.assertTrue(destinos)
        self.assertEqual([d for d in destinos if not d.startswith(("https://", "http://", "#"))], [])
        self.assertTrue(all("noreferrer" in a["rel"] for a in self.lector.todas("a") if not a["href"].startswith("#")))

    def test_la_politica_solo_autoriza_el_estilo_y_el_programa_propios(self):
        politica = self.lector.todas("meta", **{"http-equiv": "Content-Security-Policy"})[0]["content"]
        self.assertIn("default-src 'none'", politica)
        self.assertNotIn("unsafe", politica)
        for etiqueta in ("style", "script"):
            contenido = re.search(rf"<{etiqueta}>(.*?)</{etiqueta}>", self.html, re.S)[1]
            huella = base64.b64encode(hashlib.sha256(contenido.encode()).digest()).decode()
            self.assertIn(f"{etiqueta}-src 'sha256-{huella}'", politica)

    def test_lleva_dentro_la_letra_de_los_titulares(self):
        politica = self.lector.todas("meta", **{"http-equiv": "Content-Security-Policy"})[0]["content"]
        self.assertIn("font-src data:;", politica)
        [dentro] = re.findall(r'@font-face \{ font-family: Lapidaria; src: url\("data:font/woff;base64,([\w+/=]+)"\) format\("woff"\)', self.html)
        self.assertEqual(base64.b64decode(dentro), (resources.files(informe) / "lapidaria.woff").read_bytes())
        self.assertIn("--titular: Lapidaria,", self.html)

    def test_no_pide_nada_a_la_red(self):
        self.assertEqual([a for e, a in self.lector.etiquetas if "src" in a], [])
        self.assertTrue(all(a["href"].startswith("data:") for a in self.lector.todas("link")))

    def test_quita_los_caracteres_que_invierten_el_texto(self):
        self.assertNotIn("\u202e", self.html)

    def test_markdown_no_se_sale_de_sus_bloques(self):
        fuera, valla = [], ""
        for linea in markdown(estado(HOSTIL)).splitlines():
            marca = re.match(r"`{3,}", linea)
            if marca and not valla:
                valla = marca[0]
            elif valla and linea == valla:
                valla = ""
            elif not valla:
                fuera.append(re.sub(r"(`+)(?!`).*?(?<!`)\1(?!`)", "", linea))
        self.assertEqual(valla, "")
        self.assertEqual([l for l in fuera if "<script" in l.replace("\\<", "") or l == "# titulo"], [])


class Ordenes(unittest.TestCase):
    def test_se_pueden_pegar_tal_cual_en_una_terminal(self):
        programa = Path(__file__).resolve().parents[1] / "eyeofgod"
        carpeta = carpeta_temporal(self)
        for nombre, contenido in (("vacia", None), ("enlazado", programa), ("otro", Path("/bin/true"))):
            (carpeta / nombre).mkdir()
            if contenido:
                (carpeta / nombre / "eyeofgod").symlink_to(contenido)
            with self.subTest(nombre), mock.patch.dict(os.environ, {"PATH": str(carpeta / nombre)}):
                esperado = "eyeofgod" if contenido == programa else str(programa)
                self.assertEqual(shlex.split(orden_ojo("continuar", Path("/mis cosas/x"))), [esperado, "continuar", "/mis cosas/x"])


class Contenido(unittest.TestCase):
    def ver(self, e, carpeta="/tmp/resultados/acme"):
        return Lector(pagina(e, carpeta))

    def test_cabecera_en_lenguaje_normal(self):
        visible = self.ver(estado()).visible
        self.assertIn("Escaneo normal del 28 de diciembre de 2026, 14:05", visible)
        self.assertIn("1 h 12 min", visible)
        self.assertIn("12 345 peticiones web.", visible)

    def test_no_presume_de_contar_el_trafico_de_otros(self):
        e = estado()
        for externas, final in ((["nmap"], "nmap."), (["nmap", "ffuf"], "nmap y ffuf."), (["nmap", "ffuf", "nuclei"], "nmap, ffuf y nuclei.")):
            e.externas = externas
            self.assertIn(f"peticiones web, sin contar las de {final}", self.ver(e).visible)
        e.peticiones = 0
        self.assertIn("no hizo peticiones web al objetivo, sin contar las de nmap, ffuf y nuclei.", self.ver(e).visible)

    def test_hallazgos_del_mas_grave_al_mas_leve_con_su_prueba(self):
        lector = self.ver(estado())
        self.assertEqual([a["data-sev"] for a in lector.todas("details") if "data-sev" in a], ["critica", "alta", "info"])
        for trozo in ("Fichero .env accesible", "con una comilla", "curl -sk https://h0.acme.com/.env", "Probable", "Usa parámetros"):
            self.assertIn(trozo, lector.visible)

    def test_por_donde_empezar_explica_los_motivos(self):
        visible = self.ver(estado()).visible
        inicio = visible.index("Por dónde empezar", visible.index("peticiones"))
        self.assertRegex(visible[inicio:inicio + 700], r"h0\.acme\.com.*Fichero \.env accesible.*Sube ficheros")

    def test_inventario_pistas_y_cobertura(self):
        visible = self.ver(estado()).visible
        for trozo in ("Tienda", "PHP 8.1", "Fastly", "6379", "Redis 7.0", "AS64500", "crt.sh", "destino.test", "cubo.s3.amazonaws.com", "https://h0.acme.com/subir",
                      "https://h0.acme.com/admin", "-335242539", "Nombres y DNS", "La fuente wayback no respondió"):
            self.assertIn(trozo, visible)

    def test_lleva_dentro_la_foto_de_cada_sitio(self):
        carpeta, e = carpeta_temporal(self), estado()
        (carpeta / "fotos").mkdir()
        (carpeta / "fotos/a.jpg").write_bytes(b"\xff\xd8\xff una foto")
        (carpeta / "secreto.jpg").write_bytes(b"\xff\xd8\xff privado")
        base = next(iter(e.webs))
        for foto, cuantas in (("fotos/a.jpg", 1), ("fotos/no-esta.jpg", 0), ("fotos/../secreto.jpg", 0), ("/etc/passwd", 0)):
            e.webs[base]["foto"] = foto
            fotos = Lector(pagina(e, carpeta)).todas("img")
            self.assertEqual(len(fotos), cuantas, foto)
        e.webs[base]["foto"] = "fotos/a.jpg"
        [foto] = Lector(pagina(e, carpeta)).todas("img")
        self.assertEqual(foto["src"], "data:image/jpeg;base64," + base64.b64encode(b"\xff\xd8\xff una foto").decode())
        self.assertIn(base, foto["alt"])

    def test_dice_lo_que_se_ha_dejado_escrito_en_el_sitio(self):
        for texto in (pagina(estado(), "/tmp/x"), markdown(estado())):
            self.assertIn("Lo que se ha dejado en el sitio", texto)
            self.assertIn("https://h0.acme.com/contacto", texto)
            self.assertIn("ojo1a2b", texto)
        limpio = estado()
        limpio.dejado = []
        self.assertNotIn("Lo que se ha dejado", pagina(limpio, "/tmp/x") + markdown(limpio))

    def test_lo_que_cuenta_cada_equipo_por_dentro(self):
        visto = Lector(pagina(estado(), "/r"))
        for dato in ("Por dentro de cada equipo", "dc01.acme.htb", "Windows 10", "Su reloj va 7 min adelantado", "Kerberos", "Clave temporal: Ol…4!", "Backups", "-u svc", "Role: master"):
            self.assertIn(dato, visto.visible)
        self.assertLess(visto.visible.index("web.config"), visto.visible.index("leeme.txt"))  # primero lo que da que pensar
        texto = markdown(estado())
        for dato in ("## Por dentro de cada equipo", "dc01.acme.htb", "ares", "Backups", "web.config", "SNMP: argumentos"):
            self.assertIn(dato, texto)

    def test_sin_nada_que_contar_de_los_equipos_no_sale_la_seccion(self):
        e = Estado("Acme", ips={"203.0.113.7": {"nombres": [], "asn": "", "organizacion": "", "proveedor": "", "cdn": False, "puertos": {}, "equipo": {}}})
        self.assertNotIn("Por dentro", Lector(pagina(e, "/r")).visible)
        self.assertNotIn("Por dentro", markdown(e))

    def test_marca_lo_nuevo_solo_si_hay_con_que_comparar(self):
        self.assertNotIn("Nuevo", self.ver(estado()).visible)
        e = estado()
        e.anterior = "2026-12-20T10:00:00+01:00"
        e.comparar(Estado("Acme"))
        visible = self.ver(e).visible
        self.assertIn("Nuevo", visible)
        self.assertIn("20 de diciembre de 2026", visible)

    def test_escaneo_a_medias_dice_como_seguir(self):
        e = estado()
        e.fin = ""
        visible = self.ver(e, "/home/yo/mis resultados").visible
        self.assertIn(orden_ojo("continuar", "/home/yo/mis resultados"), visible)

    def test_una_fase_omitida_no_parece_hecha(self):
        e = estado()
        e.fases["nuclei"] = {"titulo": "Plantillas de nuclei", "estado": "omitida", "resumen": "nuclei no está instalado", "segundos": 0}
        self.assertIn("Omitida", self.ver(e).visible)

    def test_un_escaneo_pasivo_no_afirma_lo_que_no_ha_mirado(self):
        e = Estado("Acme", fin="2026-12-28T15:17:33+01:00", opciones={"modo": "pasivo"})
        e.fases = {"pasivo": {"titulo": "Fuentes públicas", "estado": "hecha", "resumen": "2 nombres", "segundos": 9}}
        e.subdominios = {n: {"fuentes": ["crt.sh"], "ips": [], "cname": [], "comodin": False} for n in ("www.acme.com", "dev.acme.com")}
        visible = self.ver(e).visible
        self.assertIn("Sin comprobar", visible)
        self.assertNotIn("No resuelve", visible)
        for texto in (visible, markdown(e)):
            self.assertNotIn("No se detectó ningún fallo", texto)
            self.assertIn("no busca fallos", texto)
            self.assertIn("dev.acme.com", texto)
        carpeta = carpeta_temporal(self)
        escribir(e, carpeta)
        self.assertEqual((carpeta / "subdominios.txt").read_text(), "dev.acme.com\nwww.acme.com\n")

    def test_sin_hallazgos_y_sin_datos_tambien_se_entiende(self):
        lector = self.ver(Estado("Vacío", opciones={"modo": "normal"}, fin="2026-12-28T15:17:33+01:00"))
        self.assertIn("No se detectó ningún fallo", lector.visible)
        self.assertEqual(lector.todas("section", id="sitios"), [])

    def test_si_no_hubo_donde_mirar_no_parece_un_objetivo_sano(self):
        fases = {"web": {"titulo": "Sitios web", "estado": "hecha", "resumen": "0 sitios web", "segundos": 1.0}}
        e = Estado("Apagado", opciones={"modo": "normal"}, fases=fases, fin="2026-12-28T15:17:33+01:00")
        for texto in (self.ver(e).visible, markdown(e)):
            self.assertNotIn("No se detectó ningún fallo", texto)
            self.assertIn("ningún puerto abierto ni ningún sitio web", texto)
        e.ips["203.0.113.7"] = {"nombres": [], "asn": "", "organizacion": "", "proveedor": "", "cdn": False, "puertos": {"22": {"servicio": "ssh", "producto": "", "version": "", "saludo": ""}}}
        self.assertIn("No se detectó ningún fallo", self.ver(e).visible)

    def test_si_se_paro_antes_de_buscar_fallos_no_dice_que_no_los_haya(self):
        e = Estado("Parado", opciones={"modo": "normal"}, fases={"pasivo": {"titulo": "Fuentes públicas", "estado": "interrumpida", "resumen": "interrumpida antes de terminar", "segundos": 9.0}})
        for texto in (self.ver(e).visible, markdown(e)):
            self.assertIn("se paró antes de buscar fallos", texto)
            self.assertNotIn("pasivo no busca", texto)
            self.assertNotIn("No se detectó ningún fallo", texto)
        e.fases["vulns"] = {"titulo": "Vulnerabilidades", "estado": "hecha", "resumen": "0 fallos", "segundos": 1.0}
        self.assertIn("No se detectó ningún fallo", self.ver(e).visible)

    def test_las_tablas_enormes_se_recortan_y_dicen_donde_esta_el_resto(self):
        lector = self.ver(estado(n=2600))
        self.assertLess(len(lector.todas("tr")), 5000)
        self.assertIn("subdominios.txt", lector.visible)

    def test_el_menu_lleva_a_secciones_que_existen(self):
        for e in (estado(), Estado("Vacío")):
            lector = self.ver(e)
            ids = [a["id"] for _, a in lector.etiquetas if "id" in a]
            self.assertEqual(len(ids), len(set(ids)))
            self.assertEqual({a["href"][1:] for a in lector.todas("a") if a["href"].startswith("#")} - set(ids), set())


class Aspecto(unittest.TestCase):
    """El informe y la ventana son el mismo programa: comparten colores, icono, nombre y dibujo."""

    def setUp(self):
        self.html = pagina(estado(), "/tmp/x")
        self.lector = Lector(self.html)

    def recurso(self, nombre):
        return resources.files(informe).joinpath(nombre).read_text(encoding="utf-8")

    def test_usa_el_tema_y_el_icono_del_programa(self):
        self.assertIn(self.recurso("tema.css"), self.html)
        self.assertEqual(unquote(self.lector.todas("link", rel="icon")[0]["href"]), f"data:image/svg+xml,{self.recurso('icono.svg')}")

    def test_lleva_el_nombre_dibujado_y_tambien_escrito(self):
        self.assertIn("\n".join(arte.NOMBRE), self.html)
        self.assertEqual(self.lector.todas("a", href="#inicio")[0]["aria-label"], "Eye of God")

    def test_la_corona_es_de_oro_y_el_ojo_cian_tambien_en_papel(self):
        estilo = self.recurso("tema.css")
        figura = "".join(re.findall(r"figure svg \{([^}]*)\}", self.html))
        color = {}
        for clase in {a["class"] for a in self.lector.todas("text")}:
            regla = re.search(rf"\.{clase}\b[^{{}}]*\{{[^}}]*color: [^;}}]*var\(--(\w+)\)", estilo)
            color[clase] = regla[1] if regla else "tinta"  # sin color propio, el del dibujo
            self.assertIn(f"--{color[clase]}:", figura, "al imprimir, el tema cambia y el dibujo sigue sobre negro")
        self.assertEqual([color.get(c) for c in ("t7", "t8", "ta", "t9", "te")], ["oro", "oro", "iris", "fantasma", "tormenta"])

    def test_el_icono_lleva_la_corona_de_oro_encima_del_ojo_cian(self):
        icono, tema = self.recurso("icono.svg"), self.recurso("tema.css")
        filas = {}
        for nombre in ("oro", "iris"):
            color = re.search(rf"--{nombre}: (#\w+)", tema)[1]
            filas[nombre] = [int(y) for d in re.findall(rf'fill="{color}" d="([^"]*)"', icono) for y in re.findall(r"M\d+ (\d+)", d)]
        self.assertTrue(filas["oro"] and filas["iris"], filas)
        self.assertLess(max(filas["oro"]), min(filas["iris"]))

    def test_el_dios_elegido_esta_entero_en_el_centro_del_iris(self):
        for cual in DIOSES:
            with self.subTest(cual), mock.patch.object(gustos, "cargar", return_value=Gustos(dios=cual)):
                documento = pagina(estado(), "/tmp/x")
                textos = Lector(documento).todas("text")
                self.assertGreater(len(textos), 100)
                letras = "".join(re.findall(r"<text [^>]*>([^<]*)</text>", documento))
                self.assertEqual(html.unescape(letras), "".join(arte.retrato(cual).letras).replace(" ", ""))
                self.assertLess(max(hypot(x, float(a["y"])) for a in textos for x in (float(a["x"]), float(a["x"]) + float(a["textlength"]))), 64)

    def test_el_informe_va_de_los_colores_elegidos_y_en_papel_se_sigue_leyendo(self):
        for elegido, manda in ((Gustos(), "zeus"), (Gustos(dios="kratos"), "kratos"), (Gustos(dios="kratos", colores="odin"), "odin")):
            with self.subTest(manda), mock.patch.object(gustos, "cargar", return_value=elegido):
                estilo = re.search(r"<style>(.*?)</style>", pagina(estado(), "/tmp/x"), re.S)[1]
                self.assertRegex(estilo, rf"@media screen {{ :root {{ {DIOSES[manda].estilo} }} }}")  # en papel mandan los de imprimir, que son oscuros
                self.assertRegex(estilo, rf"figure svg {{ --tinta: #\w+; {DIOSES[manda].estilo} }}")
                self.assertGreater(estilo.index("@media screen"), estilo.index("@media print"))


class Textos(unittest.TestCase):
    def test_formatos(self):
        self.assertEqual([duracion(s) for s in (0.4, 42, 200, 4320, 7200)], ["menos de 1 s", "42 s", "3 min", "1 h 12 min", "2 h"])
        self.assertEqual([numero(n) for n in (7, 9999, 12345, 1234567)], ["7", "9999", "12\u202f345", "1\u202f234\u202f567"])
        self.assertEqual(fecha("2026-03-01T09:05:00+01:00"), "1 de marzo de 2026, 09:05")

    def test_markdown_lleva_lo_necesario_para_reportar(self):
        texto = markdown(estado())
        for trozo in ("# Acme", "Crítica", "Fichero .env accesible", "`https://h0.acme.com/.env`", "```sh\ncurl -sk https://h0.acme.com/.env\n```", "Por dónde empezar", "La fuente wayback no respondió"):
            self.assertIn(trozo, texto)


class Ficheros(unittest.TestCase):
    def test_escribe_informe_y_listas_solo_para_el_usuario(self):
        carpeta = carpeta_temporal(self)
        e = estado(n=2)
        e.subdominios["muerto.acme.com"] = {"fuentes": [], "ips": [], "cname": [], "comodin": False}
        self.assertEqual(escribir(e, carpeta), carpeta / "informe.html")
        self.assertEqual((carpeta / "subdominios.txt").read_text(), "h0.acme.com\nh1.acme.com\n")
        self.assertEqual((carpeta / "sitios.txt").read_text(), "https://h0.acme.com\nhttps://h1.acme.com\n")
        self.assertEqual((carpeta / "urls.txt").read_text(), "https://h0.acme.com/a?id=1\n")
        self.assertEqual({f.name: f.stat().st_mode & 0o777 for f in carpeta.iterdir()},
                         dict.fromkeys(("informe.html", "informe.md", "subdominios.txt", "sitios.txt", "urls.txt"), 0o600))


if __name__ == "__main__":
    unittest.main()
