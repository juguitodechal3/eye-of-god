"""La ventana: la página del servidor, sin navegador alrededor. Necesita PyGObject, GTK 4 y WebKitGTK 6."""

from __future__ import annotations

import signal
import time
from contextlib import suppress
from pathlib import Path
from urllib.parse import urlsplit

import gi

for _pieza, _version in (("Gdk", "4.0"), ("Gtk", "4.0"), ("WebKit", "6.0")):
    gi.require_version(_pieza, _version)

from gi.repository import Gdk, Gio, GLib, GObject, Gtk, WebKit  # noqa: E402

from ..escaneo import ErrorUso  # noqa: E402
from . import ID  # noqa: E402
from .servidor import Servidor, abrir_fuera  # noqa: E402
from .trabajo import Trabajo, anuncio  # noqa: E402

NOMBRE = "Eye of God"
ESPERA = 20  # segundos que se le dan a un escaneo para guardar antes de cerrar
SEGUIDAS = 10  # segundos entre dos caídas para darlo por imposible
_menu = WebKit.ContextMenuAction
ICONO = Path(__file__).resolve().parent.parent / "informe/icono.svg"
MENU = {_menu.COPY, _menu.CUT, _menu.PASTE, _menu.PASTE_AS_PLAIN_TEXT, _menu.DELETE, _menu.SELECT_ALL, _menu.COPY_LINK_TO_CLIPBOARD}


def abrir(raiz: Path) -> int:
    if not Gdk.Display.get_default():
        raise ErrorUso("aquí no hay ninguna pantalla donde abrir la ventana. Desde la terminal: eyeofgod escanear mi-alcance.txt")
    return Programa(raiz).run([])


class Programa(Gtk.Application):
    """Uno solo por escritorio: abrirlo otra vez trae delante la ventana que ya hay."""

    def __init__(self, raiz: Path):
        super().__init__(application_id=ID)
        GLib.set_prgname(ID)
        self.trabajo = Trabajo(raiz)
        self.servidor: Servidor | None = None
        self.ventana: Gtk.ApplicationWindow | None = None
        self.vista: WebKit.WebView | None = None
        self._pregunta: Gtk.AlertDialog | None = None
        self._limite = 0.0  # hasta cuándo esperar a que se guarde; cero si no se está cerrando
        self._caida = -SEGUIDAS

    def do_startup(self) -> None:
        Gtk.Application.do_startup(self)
        for senal in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            if signal.getsignal(senal) != signal.SIG_IGN:  # así se respeta «nohup»
                signal.signal(senal, lambda *_: self.salir())
        for nombre, teclas, hacer in (
                ("cerrar", ["<Control>q", "<Control>w"], lambda *_: self.ventana.close()),
                ("acercar", ["<Control>plus", "<Control>equal", "<Control>KP_Add"], lambda *_: self._ampliar(1.1)),
                ("alejar", ["<Control>minus", "<Control>KP_Subtract"], lambda *_: self._ampliar(1 / 1.1)),
                ("natural", ["<Control>0", "<Control>KP_0"], lambda *_: self.vista.set_zoom_level(1)),
                ("completa", ["F11"], lambda *_: self.ventana.unfullscreen() if self.ventana.is_fullscreen() else self.ventana.fullscreen())):
            accion = Gio.SimpleAction.new(nombre, None)
            accion.connect("activate", hacer)
            self.add_action(accion)
            self.set_accels_for_action(f"app.{nombre}", teclas)
        self.trabajo.al_terminar = lambda final: GLib.idle_add(self._avisar, final)  # lo llama el hilo del escaneo
        self.servidor = Servidor(self.trabajo)
        self.servidor.empezar()

    def do_activate(self) -> None:
        if not self.ventana:
            ajustes = Gtk.Settings.get_default().props
            if hasattr(Gtk, "InterfaceColorScheme"):  # desde GTK 4.20
                ajustes.gtk_interface_color_scheme = Gtk.InterfaceColorScheme.DARK
            else:
                ajustes.gtk_application_prefer_dark_theme = True
            self.vista = self._crear_vista()
            self.ventana = Gtk.ApplicationWindow(application=self, title=NOMBRE, icon_name=ID, default_width=1280, default_height=860, child=self.vista)
            self.ventana.connect("close-request", self._al_cerrar)
            self.vista.bind_property("title", self.ventana, "title", GObject.BindingFlags.DEFAULT, lambda _, titulo: titulo or NOMBRE)
            self.vista.load_uri(self.servidor.direccion)
        self.ventana.present()

    def do_shutdown(self) -> None:
        self.servidor.cerrar()
        Gtk.Application.do_shutdown(self)

    # ---- cerrar ------------------------------------------------------------

    def _al_cerrar(self, _) -> bool:
        """Con un escaneo en marcha pregunta antes. A quien insiste no se le pregunta dos veces."""
        if not self.trabajo.ocupado:
            return False
        if self._pregunta:
            self.salir()
        else:
            self._pregunta = Gtk.AlertDialog(message="Hay un escaneo en marcha", detail="Si cierras, se para y se guarda, y los que esperen en la cola también. Podrás seguirlos otro día.",
                                             buttons=["Seguir escaneando", "Parar y cerrar"], cancel_button=0, default_button=1)
            self._pregunta.choose(self.ventana, None, self._contestar)
        return True

    def _contestar(self, pregunta: Gtk.AlertDialog, respuesta: Gio.AsyncResult) -> None:
        self._pregunta = None
        with suppress(GLib.Error):  # la quitaron sin contestar
            if pregunta.choose_finish(respuesta) == 1:
                self.salir()

    def salir(self) -> None:
        """Para lo que haya en marcha, espera a que se guarde y cierra. Si se pide otra vez, no espera más."""
        if self._limite or not self.trabajo.ocupado:
            self.quit()
            return
        self._limite = time.monotonic() + ESPERA
        self.trabajo.parar()
        self.ventana.set_visible(False)
        GLib.timeout_add(50, self._esperar)

    def _esperar(self) -> bool:
        if self.trabajo.en_marcha and time.monotonic() < self._limite:
            return True
        self.quit()
        return False

    # ---- la página ---------------------------------------------------------

    def _crear_vista(self) -> WebKit.WebView:
        sesion = WebKit.NetworkSession.new_ephemeral()  # aquí se ven fallos sin parchear: nada queda en el disco
        sesion.set_proxy_settings(WebKit.NetworkProxyMode.NO_PROXY, None)
        ajustes = WebKit.Settings(enable_fullscreen=False, enable_html5_database=False, enable_media=False, enable_media_stream=False,
                                  enable_page_cache=False, enable_webaudio=True, enable_webgl=True, enable_webrtc=False)  # con WebGL se dibujan los dioses renderizados
        suena = WebKit.WebsitePolicies(autoplay=WebKit.AutoplayPolicy.ALLOW)  # la entrada, sin tener que pulsar nada antes
        vista = WebKit.WebView(network_session=sesion, settings=ajustes, website_policies=suena)
        vista.set_background_color(Gdk.RGBA(0, 0, 0, 1))
        vista.connect("decide-policy", self._decidir)
        vista.connect("context-menu", self._recortar_menu)
        vista.connect("web-process-terminated", self._recuperar)
        return vista

    def _decidir(self, _, decision: WebKit.PolicyDecision, tipo: WebKit.PolicyDecisionType) -> bool:
        """Aquí dentro solo entra el programa. Un enlace del informe se abre en el navegador, y solo si alguien lo pulsa."""
        if tipo == WebKit.PolicyDecisionType.RESPONSE:
            return False
        accion = decision.get_navigation_action()
        destino = accion.get_request().get_uri()
        if tipo == WebKit.PolicyDecisionType.NAVIGATION_ACTION and destino.startswith((f"http://{self.servidor.sitio}/", "about:blank")):
            return False
        decision.ignore()
        if accion.is_user_gesture() and urlsplit(destino).scheme in ("http", "https"):
            with suppress(OSError):
                abrir_fuera(destino)
        return True

    def _recortar_menu(self, _, menu: WebKit.ContextMenu, *__) -> bool:
        """Del botón derecho quedan copiar y pegar: lo demás es de un navegador. Sin nada que ofrecer, no sale."""
        for opcion in menu.get_items():
            if opcion.get_stock_action() not in MENU:
                menu.remove(opcion)
        return not menu.get_n_items()

    def _recuperar(self, vista: WebKit.WebView, _) -> None:
        """Si se cae quien dibuja, el escaneo sigue: basta con abrir otra vez la página."""
        ahora = time.monotonic()
        if ahora - self._caida < SEGUIDAS:
            Gtk.AlertDialog(message="La ventana no consigue dibujarse", detail="Ciérrala y ábrelo en tu navegador con: eyeofgod abrir --navegador").show(self.ventana)
        else:
            GLib.idle_add(vista.load_uri, self.servidor.direccion)
        self._caida = ahora

    def _ampliar(self, cuanto: float) -> None:
        self.vista.set_zoom_level(min(3, max(0.5, self.vista.get_zoom_level() * cuanto)))

    def _avisar(self, final: dict) -> None:
        """Un aviso del escritorio, si no se está mirando la ventana. Al pulsarlo, la trae delante."""
        if not self._limite and final["animo"] != "parado" and not self.ventana.is_active():
            titulo, texto = anuncio(final)
            aviso = Gio.Notification.new(titulo)
            aviso.set_body(texto)
            aviso.set_icon(Gio.FileIcon.new(Gio.File.new_for_path(str(ICONO))))
            self.send_notification(f"escaneo {final['id']}", aviso)  # uno por escaneo: con el mismo nombre, el último borraría los demás
