"""Repite un escaneo cada cierto tiempo con un temporizador del usuario, y avisa en el escritorio solo si hay algo nuevo."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from . import marcas
from .alcance import Alcance
from .escaneo import ErrorUso, SinPermiso, apodo
from .informe.texto import PROGRAMA, SEVERIDAD
from .modelo import Estado, cuenta, limpiar

# Cada cuánto: lo que dice systemd, lo que dice cron, el azar que se le añade y cómo se cuenta.
CADA = {f"{h}h": (f"*-*-* 00/{h}:00:00", f"0 */{h} * * *", "10min", f"cada {h} horas" if h > 1 else "cada hora") for h in (1, 2, 3, 4, 6, 8, 12)} | {
    "1d": ("*-*-* {hora}:00", "{minuto} {solo_hora} * * *", "30min", "cada día"), "7d": ("{dia} *-*-* {hora}:00", "{minuto} {solo_hora} * * {numero_dia}", "1h", "cada semana")}
_DIAS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")

SERVICIO = """\
# Lo ha escrito Eye of God. Para quitarlo: eyeofgod vigilar ALCANCE --dejar
[Unit]
Description=Eye of God vigila {descripcion}

[Service]
Type=oneshot
ExecStart={orden}
Nice=15
IOSchedulingClass=idle

[X-EyeOfGod]
Alcance={alcance}
Programa={programa}
Cada={cada}
"""
RELOJ = """\
# Lo ha escrito Eye of God. Para quitarlo: eyeofgod vigilar ALCANCE --dejar
[Unit]
Description=Eye of God vigila {descripcion}

[Timer]
OnCalendar={cuando}
RandomizedDelaySec={azar}
Persistent=true

[Install]
WantedBy=timers.target
"""


@dataclass(frozen=True)
class Vigilado:
    unidad: str  # sin «.service» ni «.timer»
    programa: str
    alcance: Path
    cada: str
    proximo: str = ""
    fallo: bool = False

    @property
    def cuando(self) -> str:
        return CADA[self.cada][3] if self.cada in CADA else self.cada


def encender(ruta: Path, cada: str, resultados: Path) -> list[Path]:
    """Los ficheros que ha escrito."""
    ruta = ruta.resolve()
    alcance = Alcance.leer(ruta)
    if not alcance.autorizacion:
        raise SinPermiso("falta decir de dónde sale el permiso")
    if any(c in str(p) for c in "\n\r" for p in (ruta, resultados, PROGRAMA)):
        raise ErrorUso("la ruta tiene un salto de línea: cámbiale el nombre")
    programa = alcance.programa or ruta.stem
    orden = [str(PROGRAMA), "escanear", str(ruta), "--salida", str(resultados), "--avisar"]
    calendario, cron, azar, _ = CADA[cada]
    ahora = datetime.now()
    huecos = {"hora": f"{ahora:%H:%M}", "minuto": ahora.minute, "solo_hora": ahora.hour, "dia": _DIAS[ahora.weekday()], "numero_dia": ahora.isoweekday() % 7}
    if not _systemd("show-environment"):
        raise ErrorUso(f"no hay un systemd de usuario al que pedírselo. Si usas cron, la línea es esta:\n\n    {cron.format(**huecos)} {shlex.join(orden).replace('%', chr(92) + '%')}")
    unidad = f"eyeofgod-{apodo(programa)}"
    datos = {"descripcion": _de_systemd(limpiar(programa, 80)), "alcance": _de_systemd(str(ruta)), "programa": _de_systemd(limpiar(programa, 80)), "cada": cada, "orden": " ".join(map(_argumento, orden)),
             "cuando": calendario.format(**huecos), "azar": azar}
    carpeta = _carpeta()
    carpeta.mkdir(parents=True, exist_ok=True)
    escritos = [carpeta / f"{unidad}.service", carpeta / f"{unidad}.timer"]
    for fichero, plantilla in zip(escritos, (SERVICIO, RELOJ)):
        fichero.write_text(plantilla.format(**datos), encoding="utf-8")
    if not _systemd("daemon-reload") or not _systemd("enable", "--now", f"{unidad}.timer"):
        for fichero in escritos:
            fichero.unlink(missing_ok=True)
        raise ErrorUso("systemd no ha querido encender el temporizador, así que no se ha dejado nada escrito")
    return escritos


def apagar(ruta: Path) -> list[Path]:
    """Los ficheros que ha quitado. Vale aunque el alcance ya no esté."""
    ruta = ruta.resolve()
    quitados = []
    for v in vigilados(preguntar=False):
        if v.alcance == ruta:
            _systemd("disable", "--now", f"{v.unidad}.timer")
            for fichero in (_carpeta() / f"{v.unidad}.service", _carpeta() / f"{v.unidad}.timer"):
                with suppress(FileNotFoundError):
                    fichero.unlink()
                    quitados.append(fichero)
    if quitados:
        _systemd("daemon-reload")
    return quitados


def vigilados(preguntar: bool = True) -> list[Vigilado]:
    lista = []
    for fichero in sorted(_carpeta().glob("eyeofgod-*.service")):
        with suppress(OSError):
            texto = fichero.read_text(encoding="utf-8", errors="replace")
            datos = {m[1]: m[2].replace("%%", "%") for m in re.finditer(r"(?m)^(Alcance|Programa|Cada)=(.*)$", texto)}
            if len(datos) == 3:
                estado = _preguntar(fichero.stem) if preguntar else {}
                lista.append(Vigilado(fichero.stem, datos["Programa"], Path(datos["Alcance"]), datos["Cada"], estado.get("NextElapseUSecRealtime", ""), estado.get("Result", "success") not in ("success", "")))
    return lista


def avisar(e: Estado, carpeta: Path) -> None:
    """Un aviso si hay fallos nuevos, o al acabar el primer escaneo. Sin direcciones: el aviso lo ve cualquiera que mire la pantalla."""
    e, _ = marcas.sin_falsos(e, marcas.leer(carpeta))
    nuevos = [h for h in e.ordenados() if h.nuevo]
    if e.anterior and not nuevos or not e.fin:
        return
    if e.anterior:
        texto = f"{cuenta(len(nuevos), 'fallo nuevo', 'fallos nuevos')}. Lo más grave: {limpiar(nuevos[0].titulo, 80)} ({SEVERIDAD[nuevos[0].severidad][0]})"
    else:
        texto = f"Primer escaneo terminado: {cuenta(len(e.hallazgos), 'fallo', 'fallos')}. Desde ahora solo avisa si aparece algo nuevo"
    if orden := shutil.which("notify-send"):
        with suppress(OSError, subprocess.TimeoutExpired):
            subprocess.run([orden, "--app-name=Eye of God", "--", f"Eye of God: {limpiar(e.programa, 60)}", _sin_direcciones(texto)], timeout=10, capture_output=True)
    if webhook := os.environ.get("EYEOFGOD_WEBHOOK", "").strip():
        enviar_webhook(webhook, f"Eye of God: {limpiar(e.programa, 60)}", _sin_direcciones(texto))


def enviar_webhook(url: str, titulo: str, texto: str) -> bool:
    """Envía un aviso JSON a un webhook HTTPS/HTTP (Discord, Slack, Telegram o genérico). Nunca lanza."""
    import json
    import urllib.request
    from urllib.parse import urlsplit
    partes = urlsplit(url)
    if partes.scheme not in ("http", "https") or not partes.hostname:
        return False
    mensaje = f"{titulo}\n{texto}"
    if "discord.com" in partes.hostname or "discordapp.com" in partes.hostname:
        carga = {"content": mensaje}
    elif "api.telegram.org" in partes.hostname and (chat := os.environ.get("EYEOFGOD_TELEGRAM_CHAT", "").strip()):
        carga = {"chat_id": chat, "text": mensaje}
    else:
        carga = {"text": mensaje, "title": titulo, "body": texto}
    req = urllib.request.Request(url, data=json.dumps(carga).encode(), headers={"Content-Type": "application/json", "User-Agent": "EyeOfGod"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            return 200 <= getattr(r, "status", 200) < 300
    except OSError:
        return False


def _sin_direcciones(texto: str) -> str:
    return re.sub(r"https?://\S+", "…", texto)


# ---- systemd ----------------------------------------------------------------

def _carpeta() -> Path:
    ajustes = Path(os.environ.get("XDG_CONFIG_HOME", ""))
    return (ajustes if ajustes.is_absolute() else Path.home() / ".config") / "systemd/user"


def _systemd(*argumentos: str) -> bool:
    try:
        return subprocess.run(["systemctl", "--user", *argumentos], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _preguntar(unidad: str) -> dict[str, str]:
    datos = {}
    for tipo, dato in (("timer", "NextElapseUSecRealtime"), ("service", "Result")):
        with suppress(OSError, subprocess.TimeoutExpired):
            r = subprocess.run(["systemctl", "--user", "show", f"{unidad}.{tipo}", "-p", dato], capture_output=True, text=True, timeout=20)
            datos |= dict(linea.split("=", 1) for linea in r.stdout.splitlines() if linea.startswith(f"{dato}="))
    if m := re.search(r"\d{4}-\d\d-\d\d \d\d:\d\d", datos.get("NextElapseUSecRealtime", "")):
        datos["NextElapseUSecRealtime"] = m[0]
    return datos


def _de_systemd(texto: str) -> str:
    return texto.replace("%", "%%")


def _argumento(texto: str) -> str:
    """Un argumento de ExecStart: entre comillas, y sin que systemd vea órdenes en «%» ni variables en «$»."""
    if re.fullmatch(r"[\w./:=-]+", texto):
        return texto
    return '"{}"'.format(texto.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$"))
