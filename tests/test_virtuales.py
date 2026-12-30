"""Una IP que solo enseña su web a quien la llama por su nombre, y un nombre que el DNS no conoce."""

import html
import itertools
import sys
import unittest
from unittest import mock

from ojodedios.fases import dns, puertos, rastreo, virtuales, web
from ojodedios.informe.texto import markdown
from ojodedios.modelo import Estado
from ojodedios.motor import Contexto
from tests.laboratorio import ServidorDNS, ServidorHTTP, carpeta_temporal, certificado
from tests.objetivo import TEXTO, contexto, pagina

PALABRAS = ["correo", "dev", "vpn", "intranet", "tienda", "api"]


class Equipo:
    """Por la IP solo redirige. Con su nombre enseña la web y, con otro que nadie anuncia, un sitio escondido."""

    def __init__(self, caso, registros=(), tls=False, sitios=None, otros=None):
        self.dns = ServidorDNS(list(registros))
        self.sitios = sitios or {"cohorte.prueba": pagina("Bienvenida <a href='/equipo'>equipo</a>", "Cohorte"), "dev.cohorte.prueba": pagina("Solo para nosotros", "Desarrollo")}
        self.otros = otros or (lambda p: (301, [TEXTO, ("Location", f"{self.esquema}://cohorte.prueba:{self.http.puerto}/")], b"<h1>301</h1>"))
        self.esquema = "https" if tls else "http"
        self.http = ServidorHTTP(self._responder, tls=certificado(carpeta_temporal(caso), "cohorte.prueba", ("DNS:cohorte.prueba", "DNS:*.cohorte.prueba")) if tls else None)
        self.alcance = f"127.0.0.1:{self.http.puerto}"
        for servidor in (self.dns, self.http):
            caso.addCleanup(servidor.cerrar)

    def _responder(self, p):
        if p.host in self.sitios:
            return (200, [TEXTO], self.sitios[p.host]) if p.ruta == "/" else (404, [TEXTO], pagina("no", "404"))
        return self.otros(p)

    def url(self, host):
        return f"{self.esquema}://{host}:{self.http.puerto}"


def mirar(caso, equipo, alcance=None, **opciones):
    ctx = contexto(caso, equipo, alcance=alcance, **opciones)
    # Con el puerto entre los de web no se espera un segundo a que salude.
    with mock.patch.object(virtuales, "palabras", return_value=PALABRAS), mock.patch.object(puertos, "WEB", (equipo.http.puerto,)):
        for fase in (dns, puertos, web):
            fase.ejecutar(ctx)
    return ctx


class Adopcion(unittest.TestCase):
    def test_mira_el_sitio_al_que_redirige_la_ip_sin_salir_de_ella(self):
        e = Equipo(self)
        ctx = mirar(self, e)
        self.assertEqual(ctx.estado.webs[e.url("cohorte.prueba")]["titulo"], "Cohorte")
        self.assertEqual(ctx.estado.subdominios["cohorte.prueba"]["ips"], ["127.0.0.1"])
        self.assertIn("redirección", " ".join(ctx.estado.subdominios["cohorte.prueba"]["fuentes"]))

    def test_mira_los_nombres_de_su_certificado(self):
        e = Equipo(self, tls=True, otros=lambda p: (200, [TEXTO], pagina("Página de fábrica", "Vacío")))
        self.assertEqual(mirar(self, e).estado.webs[e.url("cohorte.prueba")]["titulo"], "Cohorte")

    def test_mira_los_nombres_que_tu_equipo_ya_le_da(self):
        """Ni los anuncia ni están en un diccionario, pero quien escanea los apuntó en su /etc/hosts."""
        e = Equipo(self, sitios={"nb-1be3.cohorte.prueba": pagina("x", "Cuaderno"), "cohorte.prueba": pagina("x", "Cohorte")})
        hosts = {"nb-1be3.cohorte.prueba": ["127.0.0.1"], "ajeno.prueba": ["192.0.2.9"], "localhost": ["127.0.0.1"]}
        ctx = mirar(self, e, hosts=hosts)
        self.assertEqual(ctx.estado.webs[e.url("nb-1be3.cohorte.prueba")]["titulo"], "Cuaderno")
        self.assertIn("/etc/hosts", " ".join(ctx.estado.subdominios["nb-1be3.cohorte.prueba"]["fuentes"]))
        self.assertEqual(set(ctx.estado.subdominios), {"nb-1be3.cohorte.prueba", "cohorte.prueba"})
        ctx = mirar(self, e, alcance=f"{e.alcance}\n!nb-1be3.cohorte.prueba", hosts=hosts)
        self.assertNotIn("nb-1be3.cohorte.prueba", ctx.estado.subdominios)

    def test_mira_un_dominio_interno_que_aparezca_en_un_correo_o_un_enlace(self):
        for pista in ("Escribe a hola@cohorte.prueba.", "<a href='http://cohorte.prueba/x'>x</a>"):
            with self.subTest(pista):
                e = Equipo(self, otros=lambda p: (200, [TEXTO], pagina(pista, "De fábrica")))
                self.assertIn(e.url("cohorte.prueba"), mirar(self, e).estado.webs)

    def test_un_enlace_roto_a_un_dominio_de_internet_no_es_un_nombre_interno(self):
        e = Equipo(self, [("com", "NS", "ns.prueba"), ("acme.com", "A", "93.184.216.34")], otros=lambda p: (200, [TEXTO], pagina("<a href='http://ya-no-existe.com/'>x</a>", "De fábrica")))
        self.assertEqual(list(mirar(self, e).estado.webs), [e.url("127.0.0.1")])

    def test_si_el_nombre_vive_en_otra_ip_es_de_otro_sitio(self):
        e = Equipo(self, [("cohorte.prueba", "A", "93.184.216.34")])
        ctx = mirar(self, e)
        self.assertEqual(list(ctx.estado.webs), [e.url("127.0.0.1")])
        self.assertTrue(any("fuera del alcance" in n and e.url("cohorte.prueba") in n for n in ctx.estado.notas), ctx.estado.notas)

    def test_si_solo_ese_nombre_no_esta_en_el_dns_no_se_adopta_el_dominio_entero(self):
        e = Equipo(self, [("www.cohorte.prueba", "A", "93.184.216.34")])
        ctx = mirar(self, e)
        self.assertIn(e.url("cohorte.prueba"), ctx.estado.webs)
        self.assertFalse(ctx.alcance.permite("www.cohorte.prueba"))

    def test_una_exclusion_lo_impide(self):
        e = Equipo(self)
        ctx = mirar(self, e, f"{e.alcance}\n!cohorte.prueba")
        self.assertNotIn(e.url("cohorte.prueba"), ctx.estado.webs)
        self.assertFalse([p for p in e.http.peticiones if p.host == "cohorte.prueba"])

    def test_solo_vale_para_ip_escritas_en_el_alcance(self):
        e = Equipo(self, [("www.ojo.test", "A", "127.0.0.1")])
        with mock.patch("ojodedios.alcance.Alcance.permite_ip", return_value=True):
            ctx = mirar(self, e, f"www.ojo.test:{e.http.puerto}")
        self.assertEqual(list(ctx.estado.webs), [e.url("www.ojo.test")])

    def test_hereda_los_limites_de_su_ip(self):
        e = Equipo(self)
        ctx = mirar(self, e, f"{e.alcance}\n!127.0.0.1/privado\n!127.0.0.1:9")
        self.assertTrue(ctx.alcance.permite_url(e.url("cohorte.prueba") + "/x"))
        self.assertFalse(ctx.alcance.permite_url(e.url("cohorte.prueba") + "/privado/x"))
        self.assertFalse(ctx.alcance.permite("cohorte.prueba", 9))
        self.assertFalse(ctx.alcance.permite("cohorte.prueba", 8080))
        self.assertTrue(ctx.alcance.limita_rutas("cohorte.prueba", e.http.puerto))

    def test_sus_nombres_comparten_el_ritmo_de_la_ip(self):
        e = Equipo(self)
        ctx = mirar(self, e)
        self.assertEqual({k for k in ctx.cliente.ritmo._proximo if "cohorte" in k or k == "127.0.0.1"}, {"127.0.0.1"})

    def test_un_nombre_escrito_en_el_alcance_que_no_esta_en_el_dns_se_busca_en_la_ip_que_lo_anuncia(self):
        e = Equipo(self)
        ctx = mirar(self, e, f"{e.alcance}\ncohorte.prueba\n*.cohorte.prueba")
        self.assertEqual(ctx.estado.webs[e.url("cohorte.prueba")]["titulo"], "Cohorte")
        self.assertIn(e.url("127.0.0.1"), ctx.estado.webs)

    def test_continuar_conserva_los_nombres(self):
        e = Equipo(self)
        ctx = mirar(self, e)
        ctx.guardar()
        otro = Contexto(type(ctx.alcance).de_texto(ctx.alcance.texto), ctx.opciones, Estado.cargar(ctx.carpeta / "estado.json"), carpeta_temporal(self), ctx.consola)
        self.addCleanup(otro.cerrar)
        self.assertEqual(otro.pedir(e.url("dev.cohorte.prueba") + "/").estado, 200)

    def test_los_nombres_que_salen_en_el_codigo_tambien_se_miran(self):
        e = Equipo(self)
        e.sitios |= {"cohorte.prueba": pagina("<script>fetch('http://interna.cohorte.prueba/v1')</script>", "Cohorte"), "interna.cohorte.prueba": pagina("datos", "Interna")}
        ctx = mirar(self, e)
        rastreo.ejecutar(ctx)
        self.assertEqual(ctx.estado.webs[e.url("interna.cohorte.prueba")]["titulo"], "Interna")

    def test_el_informe_dice_como_abrirlos(self):
        e = Equipo(self)
        ctx = mirar(self, e)
        with mock.patch("ojodedios.informe.texto.hosts_del_sistema", return_value={}):
            self.assertIn("echo '127.0.0.1 cohorte.prueba dev.cohorte.prueba' | sudo tee -a /etc/hosts", markdown(ctx.estado))
        with mock.patch("ojodedios.informe.texto.hosts_del_sistema", return_value={"cohorte.prueba": ["127.0.0.1"]}):
            self.assertIn("echo '127.0.0.1 dev.cohorte.prueba' |", markdown(ctx.estado))
        with mock.patch("ojodedios.informe.texto.hosts_del_sistema", return_value={n: ["127.0.0.1"] for n in e.sitios}):
            self.assertNotIn("/etc/hosts", markdown(ctx.estado))


class Busqueda(unittest.TestCase):
    def encontrados(self, equipo, **opciones):
        ctx = mirar(self, equipo, **opciones)
        return sorted(n for n, d in ctx.estado.subdominios.items() if "nombre virtual" in d["fuentes"]), ctx

    def test_encuentra_el_sitio_que_nadie_anuncia(self):
        e = Equipo(self)
        nombres, ctx = self.encontrados(e)
        self.assertEqual(nombres, ["dev.cohorte.prueba"])
        self.assertEqual(ctx.estado.webs[e.url("dev.cohorte.prueba")]["titulo"], "Desarrollo")

    def test_tambien_con_https(self):
        self.assertEqual(self.encontrados(Equipo(self, tls=True))[0], ["dev.cohorte.prueba"])

    def test_si_todos_los_nombres_dan_lo_mismo_no_hay_nada_escondido(self):
        for titulo, otros in (("fija", lambda p: (200, [TEXTO], pagina(f"Hola, {html.escape(p.host)}", "Comodín"))),
                              ("cambia sola", lambda p, n=itertools.count(): (200, [TEXTO], pagina("palabra " * (next(n) % 7 + 1), "Comodín")))):
            with self.subTest(titulo):
                e = Equipo(self, tls=True, sitios={"cohorte.prueba": pagina("x", "Cohorte")}, otros=otros)
                self.assertEqual(self.encontrados(e)[0], [])

    def test_un_nombre_que_es_el_final_de_otro_no_parece_un_sitio_nuevo(self):
        """Si todo lo desconocido va a «api.», «i.» y «pi.» no son sitios: solo acaban igual."""
        with mock.patch.object(sys.modules[__name__], "PALABRAS", ["i", "pi", "dev"]):
            for destino in (lambda p, e: (301, [TEXTO, ("Location", f"http://api.cohorte.prueba:{e.http.puerto}/")], b"<h1>301</h1>"),
                            lambda p, e: (200, [TEXTO], pagina("Vete a <a href='http://api.cohorte.prueba/'>api.cohorte.prueba</a>", "Nada"))):
                with self.subTest(destino):
                    e = Equipo(self, sitios={"api.cohorte.prueba": pagina("La API", "API"), "dev.cohorte.prueba": pagina("Solo para nosotros", "Desarrollo")},
                               otros=lambda p: destino(p, e))
                    self.assertEqual(self.encontrados(e, alcance=f"127.0.0.1:{e.http.puerto}\ncohorte.prueba")[0], ["dev.cohorte.prueba"])

    def test_si_el_servidor_se_cansa_a_mitad_no_se_inventa_sitios(self):
        """Un cortafuegos que empieza a bloquear no convierte cada palabra en un sitio nuevo."""
        cuantas = itertools.count()

        def otros(p):
            if next(cuantas) > 5:
                return 403, [TEXTO], pagina("Bloqueado", "Alto")
            return 301, [TEXTO, ("Location", e.url("cohorte.prueba") + "/")], b""
        e = Equipo(self, sitios={"cohorte.prueba": pagina("x", "Cohorte")}, otros=otros)
        self.assertEqual(self.encontrados(e)[0], [])

    def test_no_prueba_los_nombres_excluidos(self):
        e = Equipo(self)
        self.assertEqual(self.encontrados(e, alcance=f"{e.alcance}\n!dev.cohorte.prueba")[0], [])
        self.assertFalse([p for p in e.http.peticiones if p.host == "dev.cohorte.prueba"])

    def test_no_deja_conexiones_abiertas(self):
        e = Equipo(self)
        _, ctx = self.encontrados(e)
        self.assertFalse([c for c in ctx.cliente._libres if c[1].startswith(("correo.", "vpn.", "intranet."))])


if __name__ == "__main__":
    unittest.main()
