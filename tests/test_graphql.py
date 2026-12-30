"""Lo que da una API de GraphQL a quien no ha entrado."""

import json
import re
import unittest
from urllib.parse import urlsplit

from ojodedios.fases import graphql
from tests.objetivo import TEXTO, con_sitio, pagina

GENTE = {"1": {"nombre": "Ana", "correo": "ana@olimpo.example", "clave_hash": "", "password": "$2b$12$" + "a" * 53}, "2": {"nombre": "Bruno", "correo": "bruno@olimpo.example", "password": "$2b$12$" + "b" * 53}}


def de(nombre, clase="SCALAR"):
    return {"kind": clase, "name": nombre, "ofType": None}


def lista(tipo):
    return {"kind": "NON_NULL", "name": None, "ofType": {"kind": "LIST", "name": None, "ofType": tipo}}


def campo(nombre, tipo, *args):
    return {"name": nombre, "args": [{"name": a, "type": t, "defaultValue": None} for a, t in args], "type": tipo}


def obligado(tipo):
    return {"kind": "NON_NULL", "name": None, "ofType": tipo}


USUARIO = {"name": "Usuario", "fields": [campo("nombre", de("String")), campo("correo", de("String")), campo("password", obligado(de("String"))), campo("amigos", lista(de("Usuario", "OBJECT")))]}
PRODUCTO = {"name": "Producto", "fields": [campo("nombre", de("String")), campo("precio", de("Int"))]}


class ConApi(unittest.TestCase):
    def mirar(self, *consultas, datos=None, tipos=(), deja=lambda p, consulta: True, cambios=(), **opciones):
        esquema = {"queryType": {"name": "Query"}, "types": [{"name": "Query", "fields": list(consultas)}, {"name": "Mutation", "fields": list(cambios)}, USUARIO, PRODUCTO, *tipos, {"name": "Int", "fields": None}]}
        self.consultas = []

        def responder(p):
            if p.ruta != "/api/graphql":
                return 404, [TEXTO], pagina("No está")
            consulta = json.loads(p.cuerpo)["query"] if p.metodo == "POST" and p.cuerpo else p.args.get("query", "")
            self.consultas.append(consulta)
            if not consulta or not deja(p, consulta):
                return 400, [("Content-Type", "application/json")], b'{"errors":[{"message":"GraphQL introspection is not allowed"}]}'
            contesta = {"__schema": esquema} if "__schema" in consulta else (datos or (lambda c: {}))(consulta)
            return 200, [("Content-Type", "application/json")], json.dumps({"data": contesta}).encode()
        ctx, self.sitio = con_sitio(self, responder, **opciones)
        return {(h.tipo, h.parametro): h for h in graphql.buscar(ctx, self.sitio.base, self.sitio.base)}


class Datos(ConApi):
    def test_una_consulta_que_da_contrasenas_a_cualquiera(self):
        hallados = self.mirar(campo("usuarios", lista(de("Usuario", "OBJECT"))), campo("productos", lista(de("Producto", "OBJECT"))),
                              datos=lambda c: {"usuarios": list(GENTE.values())} if "usuarios" in c else {"productos": [{"nombre": "Lanza", "precio": 3}]})
        self.assertEqual(set(hallados), {("graphql-introspeccion", ""), ("datos-expuestos", "usuarios")})
        h = hallados["datos-expuestos", "usuarios"]
        self.assertEqual((h.severidad, h.confianza, urlsplit(h.url).path), ("critica", "confirmada", "/api/graphql"))
        self.assertIn("{usuarios{password correo nombre}}", h.reproducir)
        self.assertNotIn("ana@olimpo", f"{h.evidencia}{h.descripcion}{h.reproducir}")

    def test_la_que_pide_un_numero_se_prueba_con_varios(self):
        def datos(c):
            return {nombre: GENTE.get(n) for nombre, n in re.findall(r"(\w+):usuario\(id:\"?(\d+)", c)}
        for tipo in ("ID", "Int"):
            hallados = self.mirar(campo("usuario", de("Usuario", "OBJECT"), ("id", obligado(de(tipo)))), datos=datos)
            self.assertIn(("datos-expuestos", "usuario"), hallados, tipo)

    def test_lo_que_va_envuelto(self):
        envueltos = [{"name": "Pagina", "fields": [campo("total", de("Int")), campo("edges", lista(de("Borde", "OBJECT")))]}, {"name": "Borde", "fields": [campo("node", de("Usuario", "OBJECT"))]}]
        hallados = self.mirar(campo("usuarios", de("Pagina", "OBJECT")), tipos=envueltos,
                              datos=lambda c: {"usuarios": {"edges": [{"node": u} for u in GENTE.values()]}} if "edges{node{" in c else {"usuarios": {"total": 2}})
        self.assertIn(("datos-expuestos", "usuarios"), hallados)

    def test_nunca_cambia_nada_ni_pide_lo_que_no_sabe_pedir(self):
        self.mirar(campo("borrarUsuario", de("Usuario", "OBJECT")), campo("logout", de("String")), campo("buscar", lista(de("Usuario", "OBJECT")), ("filtro", obligado(de("Filtro", "INPUT_OBJECT")))),
                   campo("productos", lista(de("Producto", "OBJECT"))), cambios=[campo("crearUsuario", de("Usuario", "OBJECT"))])
        lanzadas = " ".join(c for c in self.consultas if "__schema" not in c)
        self.assertIn("productos", lanzadas)
        self.assertNotRegex(lanzadas, "borrar|logout|buscar|crear|mutation")


class Cerrada(ConApi):
    def test_si_esta_cerrada_de_verdad_no_dice_nada(self):
        self.assertEqual(self.mirar(campo("productos", de("Producto", "OBJECT")), deja=lambda p, c: "__schema" not in c), {})
        self.assertLess(len(self.consultas), 8)

    def test_un_filtro_que_solo_busca_la_palabra_con_su_llave(self):
        hallados = self.mirar(campo("productos", de("Producto", "OBJECT")), deja=lambda p, c: "__schema{" not in c)
        self.assertIn("cerrad", hallados["graphql-introspeccion", ""].descripcion)
        self.assertIn("productos", " ".join(self.consultas))  # y luego sigue mirando

    def test_solo_por_get(self):
        hallados = self.mirar(campo("productos", de("Producto", "OBJECT")), deja=lambda p, c: p.metodo == "GET" and "__schema{" not in c)
        self.assertIn("query=", hallados["graphql-introspeccion", ""].reproducir)
