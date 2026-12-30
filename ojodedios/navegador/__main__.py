"""El proceso del navegador: recibe una orden por línea y contesta con lo que ha visto. Lo lanza `Navegador`."""

from __future__ import annotations

import html
import json
import os
import subprocess
import sys
import threading
import time
from collections import deque
from pathlib import Path
from urllib.parse import parse_qsl

QUIETA = 0.5  # segundos sin pedir nada para darla por terminada
LARGO = 3_000_000
ANCHO = 640  # de la foto
MAX_PEDIDAS = 400
# En una pantalla que no se ve habría una imagen por segundo, y muchas páginas esperan a la siguiente para seguir.
CON_PRISA = "window.requestAnimationFrame = (hacer) => setTimeout(() => hacer(performance.now()), 16); window.cancelAnimationFrame = clearTimeout;"


def decir(**cosas) -> None:
    sys.stdout.write(json.dumps(cosas) + "\n")
    sys.stdout.flush()


def principal(proxy: str, agente: str, a_la_vez: int) -> int:
    casa = Path(os.environ["XDG_RUNTIME_DIR"])
    pantalla = subprocess.Popen(["gtk4-broadwayd", "-u", str(casa / "web"), os.environ["BROADWAY_DISPLAY"]], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        fin = time.monotonic() + 8
        while not list(casa.glob("broadway*.socket")):
            if pantalla.poll() is not None or time.monotonic() > fin:
                decir(numero=0, falta="gtk4-broadwayd no arranca")
                return 1
            time.sleep(0.01)
        try:
            taller = _taller(proxy, agente, a_la_vez)
        except (ImportError, ValueError, RuntimeError) as e:
            decir(numero=0, falta=f"no se puede abrir WebKitGTK 6: {e}")
            return 1
        decir(numero=0)
        taller()
        return 0
    finally:
        pantalla.kill()


def _taller(proxy: str, agente: str, a_la_vez: int):
    import gi
    for pieza, version in (("Gdk", "4.0"), ("Gtk", "4.0"), ("WebKit", "6.0"), ("Soup", "3.0")):
        gi.require_version(pieza, version)
    from gi.repository import Gdk, GdkPixbuf, GLib, Gtk, Soup, WebKit
    if not Gtk.init_check():
        raise RuntimeError("no hay pantalla")

    bucle, cola, en_marcha, sesiones = GLib.MainLoop(), deque(), set(), {}

    def sesion(de: str):
        """Una por sitio y cuenta: comparte lo ya bajado, y se olvida al cerrar."""
        if de not in sesiones:
            nueva = sesiones[de] = WebKit.NetworkSession.new_ephemeral()
            nueva.set_proxy_settings(WebKit.NetworkProxyMode.CUSTOM, WebKit.NetworkProxySettings.new(proxy, None))
            nueva.set_tls_errors_policy(WebKit.TLSErrorsPolicy.IGNORE)
            nueva.set_itp_enabled(False)
            nueva.connect("download-started", lambda _, descarga: descarga.cancel())
        return sesiones[de]

    ajustes = WebKit.Settings(
        user_agent=agente or None, enable_dns_prefetching=False, enable_webrtc=False, enable_media_stream=False, enable_media=False, enable_webgl=False, enable_webaudio=False, enable_page_cache=False,
        enable_hyperlink_auditing=False, javascript_can_open_windows_automatically=False, javascript_can_access_clipboard=False, enable_fullscreen=False,
        hardware_acceleration_policy=WebKit.HardwareAccelerationPolicy.NEVER)

    class Pagina:
        def __init__(self, orden: dict):
            self.orden, self.pedidas, self.avisos, self.vivas = orden, [], [], set()
            self.empezo = self.ultimo = time.monotonic()
            self.cargada = self.recogiendo = self.acabada = False
            contenido = WebKit.UserContentManager()
            contenido.add_script(WebKit.UserScript.new(CON_PRISA, WebKit.UserContentInjectedFrames.ALL_FRAMES, WebKit.UserScriptInjectionTime.START, None, None))
            self.vista = WebKit.WebView(network_session=sesion(orden["de"]), settings=ajustes, user_content_manager=contenido, is_muted=True)
            for senal, hacer in (("load-changed", self._cambia), ("load-failed", self._falla), ("resource-load-started", self._pide), ("script-dialog", self._avisa),
                                 ("decide-policy", self._decide), ("permission-request", lambda _, p: p.deny() or True), ("authenticate", lambda _, p: p.cancel() or True),
                                 ("run-file-chooser", lambda _, p: p.cancel() or True), ("print", lambda *_: True), ("show-notification", lambda *_: True), ("enter-fullscreen", lambda *_: True),
                                 ("create", lambda *_: None), ("web-process-terminated", lambda *_: self.acabar("la página se ha venido abajo"))):
                self.vista.connect(senal, hacer)
            self.ventana = Gtk.Window(default_width=1024, default_height=700, child=self.vista)
            self.ventana.present()
            self._con_galletas(list(orden["galletas"]))
            self.reloj = GLib.timeout_add(80, self._mira)

        def _con_galletas(self, faltan: list) -> None:
            if not faltan:
                return self._abrir()
            nombre, valor, dominio, segura, solo_http = faltan.pop()
            galleta = Soup.Cookie.new(nombre, valor, dominio, "/", -1)
            galleta.set_secure(segura)
            galleta.set_http_only(solo_http)
            self.vista.get_network_session().get_cookie_manager().add_cookie(galleta, None, lambda *_: self.acabada or self._con_galletas(faltan))

        def _abrir(self) -> None:
            if self.orden["formulario"]:
                campos = "".join(f'<input type="hidden" name="{html.escape(n)}" value="{html.escape(v)}">' for n, v in parse_qsl(self.orden["formulario"], keep_blank_values=True))
                pagina = f'<meta charset="utf-8"><form method="post" action="{html.escape(self.orden["url"])}">{campos}</form><script>HTMLFormElement.prototype.submit.call(document.forms[0])</script>'
                return self.vista.load_html(pagina, self.orden["url"])
            peticion = WebKit.URIRequest.new(self.orden["url"])
            if (cabeceras := peticion.get_http_headers()) is not None:
                for nombre, valor in self.orden["cabeceras"].items():
                    cabeceras.replace(nombre, valor)
            self.vista.load_request(peticion)

        def _cambia(self, _, momento) -> None:
            self.cargada = momento == WebKit.LoadEvent.FINISHED
            self.ultimo = time.monotonic()

        def _falla(self, _, __, ___, error) -> bool:
            if not self.pedidas or not self.cargada and "ancel" not in error.message and "nterrupted" not in error.message:
                self.error = error.message
            return True

        error = ""

        def _pide(self, _, recurso, peticion) -> None:
            self.vivas.add(recurso)
            self.ultimo = time.monotonic()
            if len(self.pedidas) < MAX_PEDIDAS and not (self.orden["formulario"] and not self.pedidas and peticion.get_uri() == "about:blank"):
                self.pedidas.append((peticion.get_http_method() or "GET", peticion.get_uri()))
            for senal in ("finished", "failed", "failed-with-tls-errors"):
                recurso.connect(senal, lambda r, *_: self._llega(r))

        def _llega(self, recurso) -> None:
            self.vivas.discard(recurso)
            self.ultimo = time.monotonic()

        def _avisa(self, _, dialogo) -> bool:
            if len(self.avisos) < 20:
                self.avisos.append((dialogo.get_message() or "")[:300])
            return True

        def _decide(self, _, decision, clase) -> bool:
            if clase == WebKit.PolicyDecisionType.RESPONSE:
                if not decision.is_mime_type_supported():
                    decision.ignore()
                    return True
                return False
            adonde = decision.get_navigation_action().get_request().get_uri()
            if clase == WebKit.PolicyDecisionType.NEW_WINDOW_ACTION or not adonde.startswith(("http:", "https:", "about:")):
                decision.ignore()
                return True
            return False

        def _mira(self) -> bool:
            ahora = time.monotonic()
            if ahora - self.empezo > self.orden["plazo"] + 2:
                self.acabar("no responde")
            elif not self.recogiendo and (self.cargada and not self.vivas and ahora - self.ultimo > QUIETA or ahora - self.empezo > self.orden["plazo"]):
                self.recogiendo = True
                self.vista.evaluate_javascript(f"JSON.stringify([document.title, location.href, document.documentElement.outerHTML.slice(0, {LARGO}), Object.keys(Object.prototype).slice(0, 50)])", -1, None, None, None, self._recoge)
            return not self.acabada

        def _recoge(self, vista, resultado) -> None:
            if self.acabada:
                return
            try:
                titulo, url, texto, molde = json.loads(vista.evaluate_javascript_finish(resultado).to_string())
            except (GLib.Error, ValueError):
                return self.acabar("no se deja leer")
            self.vista_ya = {"titulo": titulo[:300], "url": url, "html": texto, "molde": molde}
            if self.orden["foto"]:
                vista.get_snapshot(WebKit.SnapshotRegion.VISIBLE, WebKit.SnapshotOptions.NONE, None, self._retrata)
            else:
                self.acabar()

        def _retrata(self, vista, resultado) -> None:
            if self.acabada:
                return
            try:
                foto = Gdk.pixbuf_get_from_texture(vista.get_snapshot_finish(resultado))
                foto.scale_simple(ANCHO, foto.get_height() * ANCHO // foto.get_width(), GdkPixbuf.InterpType.HYPER).savev(self.orden["foto"], "jpeg", ["quality"], ["75"])
            except (GLib.Error, AttributeError):
                pass  # sin foto, pero con todo lo demás
            self.acabar()

        vista_ya: dict = {}

        def acabar(self, error: str = "") -> None:
            if self.acabada:
                return
            self.acabada = True
            decir(numero=self.orden["numero"], error=error or ("" if self.vista_ya else self.error), pedidas=self.pedidas, avisos=self.avisos, **self.vista_ya)
            if error:
                self.vista.terminate_web_process()
            self.ventana.destroy()
            en_marcha.discard(self)
            siguiente()

    def siguiente() -> None:
        while cola and len(en_marcha) < a_la_vez:
            en_marcha.add(Pagina(cola.popleft()))

    def llega(linea: str) -> None:
        cola.append(json.loads(linea))
        siguiente()

    def escuchar() -> None:
        for linea in sys.stdin:
            GLib.idle_add(llega, linea)
        GLib.idle_add(bucle.quit)  # quien lo lanzó ya no está

    threading.Thread(target=escuchar, daemon=True).start()
    return bucle.run


if __name__ == "__main__":
    codigo = principal(sys.argv[1], sys.argv[2], int(sys.argv[3]))
    sys.stdout.flush()
    os._exit(codigo)
