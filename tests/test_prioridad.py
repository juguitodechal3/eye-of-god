import unittest

from ojodedios.modelo import TODO, Estado, Hallazgo
from ojodedios.prioridad import ordenar


def web(host, puerto=443, **extra):
    return {"host": host, "puerto": puerto, "esquema": "https", "inicio": f"https://{host}/", "estado": 200, "titulo": "", "tecnologias": {},
            "cortafuegos": [], "cdn": ["Cloudflare"], "redirige": "", **extra}


class Prioridad(unittest.TestCase):
    def setUp(self):
        self.e = Estado("Acme")

    def con_webs(self, *webs):
        for w in webs:
            self.e.webs[f"https://{w['host']}" + ("" if w["puerto"] == 443 else f":{w['puerto']}")] = w

    def fallo(self, activo, severidad, confianza="confirmada", tipo="x", titulo="Fallo", **extra):
        self.e.agregar(Hallazgo(tipo, titulo, severidad, confianza, activo, **extra))

    def de(self, host):
        return next(a for a in ordenar(self.e) if a.host == host)

    def test_un_fallo_grave_pesa_mas_que_muchas_senales(self):
        self.con_webs(web("www.acme.com"), web("dev-admin.acme.com", 8443, cdn=[], nuevo=True, tecnologias={"Jenkins": ""}))
        self.fallo("https://www.acme.com", "critica")
        self.assertEqual([a.host for a in ordenar(self.e)], ["www.acme.com", "dev-admin.acme.com"])

    def test_los_indicios_por_si_solos_no_adelantan_a_un_fallo_alto_probable(self):
        self.con_webs(web("dev.acme.com", 8443, cdn=[], nuevo=True, estado=403, tecnologias={"Jenkins": "", "Grafana": "", "Kibana": ""}))
        self.fallo("viejo.acme.com", "alta", "probable")
        self.assertEqual([a.host for a in ordenar(self.e)], ["viejo.acme.com", "dev.acme.com"])

    def test_muchos_fallos_leves_no_superan_a_uno_grave(self):
        for i in range(60):
            self.fallo("https://a.acme.com", "baja", tipo=f"t{i}")
        self.fallo("https://b.acme.com", "alta")
        self.assertEqual([a.host for a in ordenar(self.e)], ["b.acme.com", "a.acme.com"])

    def test_junta_por_host_lo_que_viene_como_url_puerto_o_nombre(self):
        self.fallo("https://a.acme.com:8443", "alta", titulo="Uno")
        self.fallo("a.acme.com:6379", "critica", titulo="Dos")
        self.fallo("a.acme.com", "baja", titulo="Tres")
        self.fallo("http://[2001:db8::1]:8080", "baja")
        self.assertEqual([a.host for a in ordenar(self.e)], ["a.acme.com", "2001:db8::1"])
        self.assertEqual((self.de("a.acme.com").severidad, self.de("a.acme.com").fallos), ("critica", ["Dos", "Uno", "Tres"]))

    def test_lo_que_es_de_todo_el_programa_no_senala_a_ningun_host(self):
        self.fallo(TODO, "media")
        self.assertEqual(ordenar(self.e), [])

    def test_explica_los_motivos(self):
        self.con_webs(web("dev.acme.com", 8443, cdn=[], nuevo=True, tecnologias={"Jenkins": "2.4"}, estado=403))
        base = "https://dev.acme.com:8443"
        self.e.formularios = [{"pagina": base + "/", "accion": base + "/subir", "metodo": "POST", "campos": [], "fichero": True, "clave": True}]
        self.e.parametros = {"GET x url": {"url": base + "/ver?url=x", "clases": ["ssrf", "redireccion"]}}
        self.e.rutas = [{"url": base + "/admin"}]
        senales = " | ".join(self.de("dev.acme.com").senales)
        for motivo in ("nuevo", "pruebas", "Jenkins", "sube ficheros", "acceso", "ssrf", "1 ruta", "sin cortafuegos", "8443", "403"):
            self.assertIn(motivo, senales)

    def test_el_nombre_del_propio_dominio_no_cuenta_como_entorno_de_pruebas(self):
        self.con_webs(web("www.test-admin.com"))
        self.assertEqual(self.de("www.test-admin.com").senales, [])

    def test_version_con_cve_conocidos_senala_a_todos_los_que_la_usan(self):
        self.con_webs(web("a.acme.com", tecnologias={"Apache": "2.4.49"}), web("b.acme.com", tecnologias={"Apache": "2.4.62"}))
        self.fallo(TODO, "media", tipo="version-vulnerable", parametro="Apache 2.4.49")
        self.assertIn("Apache 2.4.49 con CVE conocidos", self.de("a.acme.com").senales)
        self.assertEqual(self.de("b.acme.com").senales, [])

    def test_una_version_que_seguramente_esta_parcheada_pesa_menos(self):
        self.con_webs(web("a.acme.com", tecnologias={"nginx": "1.24.0"}), web("b.acme.com", tecnologias={"Apache": "2.4.49"}))
        self.fallo(TODO, "baja", tipo="version-vulnerable", parametro="nginx 1.24.0")
        self.fallo(TODO, "media", tipo="version-vulnerable", parametro="Apache 2.4.49")
        self.assertEqual([a.host for a in ordenar(self.e)], ["b.acme.com", "a.acme.com"])

    def test_una_aplicacion_vulnerable_no_se_cuenta_dos_veces(self):
        self.con_webs(web("a.acme.com", tecnologias={"marimo": "0.20.4"}))
        self.fallo("https://a.acme.com", "alta", "probable", tipo="version-vulnerable", parametro="marimo 0.20.4", titulo="marimo 0.20.4: 1 CVE")
        self.assertEqual((self.de("a.acme.com").fallos, self.de("a.acme.com").senales), (["marimo 0.20.4: 1 CVE"], ["usa marimo"]))

    def test_sin_haber_visitado_ningun_sitio_orienta_el_nombre(self):
        def ficha(*ips):
            return {"fuentes": ["crt.sh"], "ips": list(ips), "cname": [], "comodin": False}
        self.e.subdominios = {"www.acme.com": ficha(), "dev.acme.com": ficha()}
        self.assertEqual([(a.host, a.puntos > 0) for a in ordenar(self.e)], [("dev.acme.com", True), ("www.acme.com", False)])
        self.e.fases = {"dns": {"estado": "hecha"}}
        self.e.subdominios["www.acme.com"] = ficha("203.0.113.7")
        self.assertEqual([a.host for a in ordenar(self.e)], ["www.acme.com"])
        self.e.fases["web"] = {"estado": "hecha"}
        self.assertEqual(ordenar(self.e), [])

    def test_los_clones_quedan_al_final(self):
        self.con_webs(web("a.acme.com", cdn=[]), web("dev.acme.com", cdn=[], clon_de="https://a.acme.com"))
        self.assertEqual([(a.host, a.puntos > 0) for a in ordenar(self.e)], [("a.acme.com", True), ("dev.acme.com", False)])


if __name__ == "__main__":
    unittest.main()
