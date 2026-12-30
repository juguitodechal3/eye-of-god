import unittest

from ojodedios.alcance import Alcance, ErrorAlcance, normalizar_host

TEXTO = """
# Programa de ejemplo
@programa: Acme
@autorizacion: https://hackerone.com/acme
@cabecera: X-Bug-Bounty: cazador

acme.com
*.acme.com
https://tienda.acme.io/es
api.acme.net:8443
203.0.113.0/28          # oficina
10.10.11.5

!blog.acme.com
!*.corp.acme.com
!acme.com/logout
!203.0.113.7
"""


class Nombres(unittest.TestCase):
    def setUp(self):
        self.a = Alcance.de_texto(TEXTO)

    def test_comodin_cubre_cualquier_profundidad(self):
        self.assertTrue(self.a.permite("www.acme.com"))
        self.assertTrue(self.a.permite("a.b.c.acme.com"))

    def test_comodin_no_incluye_el_dominio_raiz(self):
        solo_comodin = Alcance.de_texto("*.acme.com")
        self.assertFalse(solo_comodin.permite("acme.com"))

    def test_dominios_parecidos_quedan_fuera(self):
        for host in ("evilacme.com", "acme.com.evil.net", "acme.co", "xacme.com"):
            self.assertFalse(self.a.permite(host), host)

    def test_la_exclusion_gana_a_la_inclusion(self):
        self.assertFalse(self.a.permite("blog.acme.com"))
        self.assertFalse(self.a.permite("vpn.corp.acme.com"))

    def test_excluir_la_raiz_no_excluye_los_subdominios(self):
        a = Alcance.de_texto("*.acme.com\nacme.com\n!acme.com")
        self.assertFalse(a.permite("acme.com"))
        self.assertTrue(a.permite("www.acme.com"))

    def test_comodin_parcial_no_cruza_etiquetas(self):
        a = Alcance.de_texto("api-*.acme.com")
        self.assertTrue(a.permite("api-eu.acme.com"))
        self.assertFalse(a.permite("api-eu.interno.acme.com"))
        self.assertFalse(a.permite("web.acme.com"))

    def test_normaliza_mayusculas_punto_final_e_idn(self):
        self.assertTrue(self.a.permite("WWW.Acme.COM."))
        a = Alcance.de_texto("ñandú.com")
        self.assertTrue(a.permite("xn--and-6ma2c.com"))

    def test_nombres_invalidos_nunca_se_permiten(self):
        for host in ("", "a b.acme.com", "x\r\n.acme.com", "-.acme.com/", "www.acme.com\n", "www\n.acme.com", None):
            self.assertFalse(self.a.permite(host), repr(host))
            self.assertIsNone(normalizar_host(host), repr(host))


class PuertosYRutas(unittest.TestCase):
    def setUp(self):
        self.a = Alcance.de_texto(TEXTO)

    def test_entrada_con_puerto_limita_a_ese_puerto(self):
        self.assertTrue(self.a.permite("api.acme.net", 8443))
        self.assertFalse(self.a.permite("api.acme.net", 443))

    def test_url_en_el_alcance_limita_a_su_puerto_y_su_ruta(self):
        self.assertTrue(self.a.permite_url("https://tienda.acme.io/es/carrito?x=1"))
        self.assertFalse(self.a.permite_url("https://tienda.acme.io/en"))
        self.assertFalse(self.a.permite_url("https://tienda.acme.io/es/../en"))
        self.assertFalse(self.a.permite_url("http://tienda.acme.io/es"))

    def test_ruta_excluida_aunque_se_disfrace(self):
        for ruta in ("/logout", "/logout?x=1", "/LOGOUT", "/%6cogout", "/%256cogout",
                     "/a/../logout", "//logout", "/logout/", "/logout;jsessionid=1", "/logout/todo"):
            self.assertFalse(self.a.permite_url("https://acme.com" + ruta), ruta)

    def test_ruta_que_solo_comparte_prefijo_sigue_permitida(self):
        self.assertTrue(self.a.permite_url("https://acme.com/logouts"))
        self.assertTrue(self.a.permite_url("https://www.acme.com/logout"))

    def test_ruta_excluida_con_asterisco_es_prefijo_literal(self):
        a = Alcance.de_texto("acme.com\n!acme.com/admin*")
        self.assertFalse(a.permite_url("https://acme.com/administrador"))

    def test_urls_enganosas(self):
        for url in ("https://acme.com@evil.net/", "https://evil.net/acme.com", "ftp://acme.com/",
                    "https://evil.net\\@acme.com/", "javascript:alert(1)", "//acme.com/", "https://acme.com:notaport/"):
            self.assertFalse(self.a.permite_url(url), url)


    def test_barra_invertida_solo_es_sospechosa_en_el_host(self):
        self.assertTrue(self.a.permite_url("https://acme.com/a\\b?c=\\d"))
        self.assertFalse(self.a.permite_url("https://acme.com/a\\..\\logout"))


class Exclusiones(unittest.TestCase):
    """Una exclusión mal entendida es tocar algo prohibido."""

    def test_una_url_vetada_lo_esta_en_todos_los_puertos(self):
        a = Alcance.de_texto("*.acme.com\n!https://pagos.acme.com\n!https://www.acme.com/borrar\n!https://api.acme.com:8443")
        for url in ("https://pagos.acme.com/", "http://pagos.acme.com/", "https://pagos.acme.com:8443/", "http://www.acme.com/borrar/1", "https://api.acme.com:8443/"):
            self.assertFalse(a.permite_url(url), url)
        for url in ("http://www.acme.com/", "https://api.acme.com/"):
            self.assertTrue(a.permite_url(url), url)

    def test_un_asterisco_en_la_ruta_vale_por_cualquier_cosa(self):
        for veto, vetadas, libres in (
                ("/borrar/*", ("/borrar", "/borrar/", "/borrar/1", "/BORRAR?id=1"), ("/borrador", "/")),
                ("/borrar/**", ("/borrar", "/borrar/a/b"), ("/borrador",)),
                ("/borrar/*/*", ("/borrar", "/borrar/a"), ("/borrador",)),
                ("/*/logout", ("/es/logout", "/a/b/logout/ya"), ("/logout", "/es/logouts")),
                ("/*.php", ("/x.php", "/a/b.php"), ("/x.phps", "/php")),
                ("/api/v*/users", ("/api/v2/users/7",), ("/api/v2/posts", "/api/users")),
                ("/api/users/{id}/delete", ("/api/users/7/delete",), ("/api/users/7",)),
                ("/api/users/:id/delete", ("/api/users/7/delete",), ("/api/users/7",)),
                ("/api/users/<id>/delete", ("/api/users/7/delete",), ("/api/users/7",))):
            a = Alcance.de_texto(f"acme.com\n!https://acme.com{veto}")
            self.assertEqual([r for r in vetadas if a.permite_url(f"https://acme.com{r}")], [], veto)
            self.assertEqual([r for r in libres if not a.permite_url(f"https://acme.com{r}")], [], veto)

    def test_un_rango_mal_escrito_es_un_error_y_no_una_linea_que_no_hace_nada(self):
        for linea in ("198.51.100.0-15", "198.51.100.1-198.51.100.15", "198.51.100.300", "198.51.100", "198.51.100.*", "198.51.100.0/33",
                      "198.51.100.0/28/", "198.51.100.0/28:443", "2001:db8::/129"):
            for signo in ("", "!"):
                with self.assertRaisesRegex(ErrorAlcance, r"así: 198\.51\.100\.0/24", msg=signo + linea):
                    Alcance.de_texto(f"acme.com\n{signo}{linea}")

    def test_la_url_de_una_ip_puede_tener_una_ruta_que_empiece_por_numero(self):
        a = Alcance.de_texto("http://198.51.100.5/2024")
        self.assertTrue(a.permite_url("http://198.51.100.5/2024/x"))
        self.assertFalse(a.permite_url("http://198.51.100.5/"))

    def test_dos_asteriscos_valen_como_uno(self):
        a = Alcance.de_texto("**.acme.com\n!**.legado.acme.com")
        self.assertTrue(a.permite("a.b.acme.com"))
        self.assertFalse(a.permite("a.b.legado.acme.com"))

    def test_vetar_una_ruta_de_una_ip_no_veta_la_ip(self):
        a = Alcance.de_texto("198.51.100.5\n!198.51.100.5/admin")
        self.assertTrue(a.permite_ip("198.51.100.5"))
        self.assertFalse(a.permite_url("http://198.51.100.5/admin"))

    def test_el_puerto_vetado_de_una_ip_lo_esta_tambien_para_los_nombres_que_llevan_a_ella(self):
        a = Alcance.de_texto("*.acme.com\n!93.184.216.34:22")
        self.assertFalse(a.permite_ip("93.184.216.34", 22))
        self.assertTrue(a.permite_ip("93.184.216.34", 443))

    def test_senala_las_que_no_quitan_nada(self):
        a = Alcance.de_texto("acme.com\n*.acme.com\nvpn.acme.net\n!pagos\n!pagos.acme.con\n!*.acme.org\n"
                             "!pagos.acme.com\n!*.legado.acme.com\n!*.acme.net\n!acme.com/borrar\n!198.51.100.0/24")
        self.assertEqual(a.sin_efecto(), ["pagos", "pagos.acme.con", "*.acme.org"])


class Limites(unittest.TestCase):
    """Las herramientas externas eligen sus propias rutas y puertos: hay que saber dónde no caben."""

    def test_sitios_con_rutas_vetadas_o_limitados_a_una_ruta(self):
        a = Alcance.de_texto(TEXTO)
        self.assertTrue(a.limita_rutas("acme.com", 443))  # !acme.com/logout
        self.assertTrue(a.limita_rutas("tienda.acme.io", 443))  # solo /es
        self.assertFalse(a.limita_rutas("www.acme.com", 443))
        self.assertFalse(a.limita_rutas("api.acme.net", 8443))

    def test_la_ruta_vetada_en_otro_puerto_no_cuenta(self):
        a = Alcance.de_texto("acme.com\n!acme.com:8080/admin")
        self.assertTrue(a.limita_rutas("acme.com", 8080))
        self.assertFalse(a.limita_rutas("acme.com", 443))


class Direcciones(unittest.TestCase):
    def setUp(self):
        self.a = Alcance.de_texto(TEXTO)

    def test_ip_dentro_y_fuera_del_rango(self):
        self.assertTrue(self.a.permite("203.0.113.3"))
        self.assertFalse(self.a.permite("203.0.113.16"))
        self.assertFalse(self.a.permite("203.0.113.7"))

    def test_nombre_que_resuelve_a_ip_publica(self):
        self.assertTrue(self.a.permite_ip("93.184.216.34"))
        self.assertTrue(self.a.permite_ip("2606:2800:220:1::1"))

    def test_nombre_que_resuelve_a_ip_interna_no_se_toca(self):
        for ip in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "100.65.1.1",
                   "0.0.0.0", "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1", "224.0.0.251"):
            self.assertFalse(self.a.permite_ip(ip), ip)

    def test_ip_interna_declarada_a_proposito_si_se_toca(self):
        self.assertTrue(self.a.permite_ip("10.10.11.5"))

    def test_nombre_que_resuelve_a_ip_excluida_no_se_toca(self):
        self.assertFalse(self.a.permite_ip("203.0.113.7"))


class Fichero(unittest.TestCase):
    def test_lee_directivas(self):
        a = Alcance.de_texto(TEXTO)
        self.assertEqual(a.programa, "Acme")
        self.assertEqual(a.autorizacion, "https://hackerone.com/acme")
        self.assertEqual(a.cabeceras, {"X-Bug-Bounty": "cazador"})

    def test_raices_para_enumerar_sin_redundancias(self):
        a = Alcance.de_texto("acme.com\n*.acme.com\n*.dev.acme.com\n*.otra.org\nsuelto.net")
        self.assertEqual(a.raices(), ["acme.com", "otra.org"])

    def test_hosts_fijos_no_incluye_excluidos(self):
        a = Alcance.de_texto("acme.com\nhttps://x.acme.io/a\n*.acme.com\nviejo.net\n!viejo.net")
        self.assertEqual(a.hosts_fijos(), ["acme.com", "x.acme.io"])

    def test_puertos_declarados_por_host(self):
        a = Alcance.de_texto("acme.com:8443\nacme.com:9000\n*.acme.com:7001")
        self.assertEqual(a.puertos_declarados("acme.com"), {8443, 9000})
        self.assertEqual(a.puertos_declarados("www.acme.com"), {7001})

    def test_por_donde_empezar_si_solo_se_autoriza_una_ruta(self):
        a = Alcance.de_texto("https://acme.com/es\n*.acme.com")
        self.assertEqual(a.ruta_inicial("acme.com", 443), "/es")
        self.assertEqual(a.ruta_inicial("www.acme.com", 443), "/")

    def test_autorizar_lo_que_cuelga_de_una_ruta_incluye_su_portada_y_empieza_por_ella(self):
        for escrito in ("https://acme.com/app/*", "https://acme.com/app/", "https://acme.com/app*"):
            a = Alcance.de_texto(escrito)
            self.assertEqual(a.ruta_inicial("acme.com", 443), "/app", escrito)
            self.assertTrue(a.permite_url("https://acme.com/app/") and a.permite_url("https://acme.com/app/x/y"), escrito)
            self.assertFalse(a.permite_url("https://acme.com/otra"), escrito)

    def test_autorizar_con_un_asterisco_en_medio_de_la_ruta_es_un_error_porque_no_hay_por_donde_empezar(self):
        for escrito in ("https://acme.com/*/api", "https://acme.com/users/{id}/fotos"):
            with self.assertRaisesRegex(ErrorAlcance, "solo puede ir al final", msg=escrito):
                Alcance.de_texto(escrito)

    def test_rechaza_alcances_desmedidos(self):
        for linea in ("*", "*.com", "*.co.uk", "*.com.mx", "*.github.io", "*.amazonaws.com",
                      "0.0.0.0/0", "10.0.0.0/8", "::/0", "acme.*"):
            with self.assertRaises(ErrorAlcance, msg=linea):
                Alcance.de_texto(linea)

    def test_el_error_dice_la_linea(self):
        with self.assertRaisesRegex(ErrorAlcance, "línea 2"):
            Alcance.de_texto("acme.com\n@autorizasion: x")

    def test_alcance_vacio_es_un_error(self):
        with self.assertRaises(ErrorAlcance):
            Alcance.de_texto("# nada\n!acme.com")


if __name__ == "__main__":
    unittest.main()
