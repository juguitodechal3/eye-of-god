"""Un puerto abierto de un equipo, y dónde se apunta lo que se va sabiendo por él."""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import shlex
import socket
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from ..alcance import es_privada
from ..analisis.claves import en_un_fichero, es_de_clave, tapar
from ..analisis.ficheros import leer_texto, sospecha
from ..analisis.js import secretos
from ..modelo import Hallazgo, cuenta, enmascarar, limpiar
from ..motor import Contexto
from ..red import ErrorPeticion
from . import virtuales
from .comun import anotar_nombre, guardar_secreto

DE_FABRICA = {"smb": 445, "ftp": 21, "rsync": 873}
MAXIMO_FICHEROS = 4_000
ABRIBLE = 512 * 1024  # más grandes no se abren
ABIERTOS = 40  # por servicio
DENTRO = 3_000  # letras que se guardan de cada uno
_EJEMPLOS = 12


@dataclass
class Servicio:
    ctx: Contexto
    ip: str
    host: str
    puerto: int
    nombre: str = ""
    fuente: str = ""  # el programa que mira, si no es este
    claves: dict[str, str] = field(default_factory=dict)  # de quién es → lo que dice, con la contraseña tapada
    ficheros: list[dict] = field(default_factory=list)
    rutas: dict[str, str] = field(default_factory=dict)  # dónde → la ruta tal como la dice el servidor

    @property
    def ficha(self) -> dict:
        return self.ctx.estado.ips[self.ip]

    @property
    def activo(self) -> str:
        return f"{self.host}:{self.puerto}"

    def abrir(self, tiempo: float = 6) -> socket.socket:
        conexion = self.ctx.cliente.tcp(self.host, self.puerto, self.ip, tiempo)
        conexion.settimeout(tiempo)
        return conexion

    # ---- lo que se sabe del equipo -----------------------------------------

    def equipo(self, hora: datetime | None = None, **datos: str) -> None:
        """Completa lo que se sabe de él, sin pisar lo que ya se sabía."""
        ficha = self.ficha.setdefault("equipo", {})
        if hora:
            datos["desfase"] = round((hora - datetime.now(UTC)).total_seconds())
        for clave, valor in datos.items():
            if valor or valor == 0:
                ficha.setdefault(clave, limpiar(valor, 120) if isinstance(valor, str) else valor)

    def se_llama(self, nombre: str, fuente: str) -> None:
        """Un nombre que el propio equipo dice tener."""
        nombre = nombre.strip(". \0").lower().removeprefix("*.")
        if re.fullmatch(r"[a-z0-9_-]+(\.[a-z0-9_-]+)+", nombre) and not nombre.replace(".", "").isdigit():
            virtuales.adoptar(self.ctx, nombre, self.ip, fuente) or anotar_nombre(self.ctx, nombre, f"{fuente} de {self.ip}")

    def usuario(self, nombre: str, nota: str = "") -> None:
        nombre, usuarios = limpiar(nombre, 80), self.ficha.setdefault("usuarios", {})
        clave = next((u for u in usuarios if u.lower() == nombre.lower()), nombre)
        if clave:
            usuarios[clave] = usuarios.get(clave) or self.sin_claves(clave, nota)

    def carpeta(self, nombre: str, tipo: str, permiso: str, comentario: str = "") -> None:
        carpetas = self.ficha.setdefault("carpetas", [])
        if not any((c["nombre"], c["tipo"]) == (nombre, tipo) for c in carpetas):
            carpetas.append({"nombre": limpiar(nombre, 200), "tipo": tipo, "permiso": permiso, "comentario": self.sin_claves(nombre, comentario)})

    def fichero(self, esquema: str, ruta: str, tamano: int, fecha: str = "") -> None:
        if len(self.ficheros) < MAXIMO_FICHEROS:
            puerto = "" if self.puerto == DE_FABRICA[esquema] else f":{self.puerto}"
            self.ficheros.append({"donde": f"{esquema}://{self.host}{puerto}/{limpiar(ruta.strip('/'), 500)}", "tamano": tamano, "fecha": limpiar(fecha, 30), "motivo": sospecha(ruta)})
            self.rutas[self.ficheros[-1]["donde"]] = ruta

    def abrir_delicados(self, bajar: Callable[[str], bytes]) -> None:
        """Se queda una copia de los pequeños y mira qué llevan. Los de internet son de otros: esos no se abren."""
        if not es_privada(self.ip):
            return
        for f in [f for f in self.ficheros if f["motivo"] and 0 < f["tamano"] <= ABRIBLE and f["donde"] in self.rutas and "copia" not in f][:ABIERTOS]:
            datos = b""
            with contextlib.suppress(ErrorPeticion, OSError, ValueError, LookupError):
                datos = bajar(self.rutas[f["donde"]])[:ABRIBLE]
            if not datos:
                continue
            nombre = re.split(r"[\\/]", self.rutas[f["donde"]])[-1]
            copia = Path("ficheros") / f"{hashlib.sha256(f['donde'].encode()).hexdigest()[:8]}_{re.sub(r'[^A-Za-z0-9.-]+', '_', nombre)[-80:]}"
            (self.ctx.carpeta / "ficheros").mkdir(mode=0o700, exist_ok=True)
            with open(os.open(self.ctx.carpeta / copia, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as salida:
                salida.write(datos)
            tapado, encontradas = tapar(leer_texto(datos), en_un_fichero)
            for s in secretos(tapado):
                encontradas.append(s.valor)
                tapado = tapado.replace(s.valor, enmascarar(s.valor))
            f |= {"copia": str(copia), "dentro": "\n".join(limpiar(r, 200) for r in tapado[:DENTRO].splitlines() if r.strip())}
            if encontradas:
                renglon = next((r for r in tapado.splitlines() if "•" in r), "")
                self._guardar(limpiar(f["donde"], 200), limpiar(renglon, 200), encontradas[:20])

    def apuntar(self, titulo: str, lineas: list[str]) -> None:
        """Algo que merece leerse y no es un fallo."""
        if lineas := [self.sin_claves(titulo, x) for x in lineas if x]:
            previas = self.ficha.setdefault("apuntes", {}).setdefault(titulo, [])
            previas += [x for x in dict.fromkeys(lineas) if x not in previas]

    # ---- contraseñas -------------------------------------------------------

    def sin_claves(self, de_quien: str, texto: str) -> str:
        """El mismo texto con las contraseñas tapadas. Las que haya van al fichero privado y a los hallazgos."""
        tapado, encontradas = tapar(texto)
        tapado = limpiar(tapado, 300)
        if encontradas:
            self._guardar(de_quien, tapado, encontradas)
        return tapado

    def atributo(self, de_quien: str, nombre: str, valor: str) -> str:
        """Como `sin_claves`, si el nombre del dato ya dice que es una contraseña."""
        if not es_de_clave(nombre, valor):
            return self.sin_claves(de_quien, valor)
        self._guardar(f"{de_quien} ({limpiar(nombre, 60)})", enmascarar(valor), [valor])
        return enmascarar(valor)

    def _guardar(self, de_quien: str, tapado: str, valores: list[str]) -> None:
        if self.claves.get(de_quien) != tapado:
            self.claves[de_quien] = tapado
            for valor in valores:
                guardar_secreto(self.ctx, "posible contraseña", self.activo, valor, de_quien)

    # ---- hallazgos ---------------------------------------------------------

    def hallazgo(self, tipo: str, titulo: str, severidad: str, confianza: str = "confirmada", **datos: str) -> None:
        self.ctx.hallazgo(Hallazgo(tipo, titulo, severidad, confianza, self.activo, parametro=self.fuente, **datos))

    def resumir(self) -> None:
        """Lo que se ha ido juntando, en un solo hallazgo de cada clase."""
        if self.claves:
            self.hallazgo(
                "posible-contrasena", f"{cuenta(len(self.claves), 'posible contraseña', 'posibles contraseñas')} a la vista en {self.nombre or 'el servicio'}", "alta", "probable",
                descripcion="Alguien la dejó escrita donde la lee cualquiera. No se ha probado si funciona: compruébalo solo si el programa lo permite.",
                evidencia="\n".join(f"{quien}: {texto}" for quien, texto in list(self.claves.items())[:_EJEMPLOS]) + "\nCompletas en secretos.jsonl",
                remedio="Cámbiala y quítala de ahí.")
        if not self.ficheros:
            return
        self.ficheros.sort(key=lambda f: f["donde"])
        vistos = {f["donde"] for f in self.ctx.estado.ficheros}
        self.ctx.estado.ficheros += [f for f in self.ficheros if f["donde"] not in vistos]
        if delicados := [f for f in self.ficheros if f["motivo"]]:
            abiertos = sum("copia" in f for f in delicados)
            self.hallazgo(
                "fichero-delicado", f"{cuenta(len(delicados), 'fichero delicado', 'ficheros delicados')} al alcance de cualquiera", "alta", "revisar",
                descripcion="Se han elegido por su nombre" + (f". {'Uno se ha abierto' if abiertos == 1 else f'{abiertos} se han abierto'}: hay copia en la carpeta del escaneo." if abiertos else ", sin abrirlos: mira tú si guardan algo."),
                evidencia="\n".join(f"{f['donde']} ({f['motivo']})" for f in delicados[:_EJEMPLOS]) + (f"\ny {len(delicados) - _EJEMPLOS} más" if len(delicados) > _EJEMPLOS else ""),
                reproducir=_traer(delicados[0]["donde"]), remedio="Pide cuenta para llegar a ellos, o sácalos de ahí.")


def _traer(donde: str) -> str:
    """La orden que baja un fichero a mano."""
    partes = urlsplit(donde.replace("#", "%23").replace("?", "%3f"))
    ruta = donde.split("/", 3)[3]
    if partes.scheme != "smb":
        return shlex.join(["curl", "-O", donde] if partes.scheme == "ftp" else ["rsync", donde, "."])
    carpeta, _, dentro = ruta.partition("/")
    puerto = ["-p", str(partes.port)] if partes.port else []
    return shlex.join(["smbclient", "-N", "-U", "%", *puerto, f"//{partes.hostname}/{carpeta}", *(["-c", para_smbclient(dentro)] if para_smbclient(dentro) else [])])


def para_smbclient(ruta: str, destino: str = "") -> str:
    """La orden «get». Vacía si el nombre lleva algo que smbclient tomaría por otra orden: con «;!» se ejecuta lo que siga en este equipo."""
    return "" if re.search(r'[";\r\n]', ruta + destino) else 'get "{}"'.format(ruta.replace("/", "\\")) + (f' "{destino}"' if destino else "")
