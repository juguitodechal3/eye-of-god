# Registro de cambios y revisión de Eye of God

Este documento resume todas las mejoras, correcciones e integraciones incorporadas al proyecto, unificando los paquetes recibidos (`ojo-de-dios-nuevo.zip`, `ojo-de-dios-ia.zip`), la renovación visual 3D/ASCII y las optimizaciones, arreglos de concurrencia y nuevas funcionalidades implementadas en esta revisión.

---

## 1. Integración de `ojo-de-dios-nuevo`

- **Importador OpenAPI/Swagger 2 y Postman (`ojodedios/importar.py`, `tests/test_importar.py`)**:
  - Reescritura de expresiones regulares para evitar retroceso exponencial (ReDoS).
  - Resolución segura de referencias `$ref` con protección frente a ciclos, soporte para definiciones Swagger 2 y extracción de parámetros desde cuerpos (`requestBody` / Postman).
- **Resolución DNS coalescida (`ojodedios/dns.py`, `tests/test_dns.py::ALaVez`)**:
  - Patrón *single-flight* mediante `Future` bajo cerrojo en `consultar` y `comodin` para no duplicar consultas simultáneas al mismo nombre.
- **Lectura de respuestas HTTP (`ojodedios/red.py`, `tests/test_red.py`)**:
  - Construcción incremental del cuerpo en `_leer()` usando `bytearray()` en lugar de concatenaciones repetidas de `bytes`.
- **Vigilancia periódica y webhooks (`ojodedios/vigilar.py`, `ojodedios/cli.py`, `tests/test_vigilar.py::AvisoFuera`)**:
  - Persistencia de avisos externos en fichero `.env` privado con permisos `0600` referenciado desde la unidad systemd con `EnvironmentFile=-...`.
  - Validación estricta de URLs de webhook, soporte para Slack y avisos claros en CLI.
- **Exportación SARIF para GitHub Code Scanning (`ojodedios/informe/exportar.py`, `tests/test_exportar.py`)**:
  - Normalización de rutas como artefactos de repositorio, huellas estables (`partialFingerprints`) y regiones compatibles con GitHub Security.
- **Grafo de ataque interactivo y seguro (`ojodedios/informe/grafo.py`, `grafo.js`, `grafo.css`, `pagina.py`, `tests/test_grafo.py`)**:
  - Generación de HTML autocontenido mediante `marcado.Seguro`, `documento(...)` y datos en `<script type="application/json">` escapando `<`.
  - Visor SVG en vanilla JS con desplazamiento, zoom, búsqueda, filtro por hallazgos y ruta crítica.
- **Renderizado WebGL, capturas y TLS de pruebas (`ojodedios/programa/ventana.py`, `render.js`, `cli.py`, `tests/laboratorio.py`, `tests/test_despues.py`, `tests/test_ventana_panel.py`)**:
  - Habilitación de `enable_webgl=True` en WebKitGTK, acotación de `naturalWidth` y recuperación ante pérdida de contexto WebGL en `render.js`.
  - Corrección del orden de fechas al comparar capturas fotográficas y generación de certificados compatibles con OpenSSL `< 3.2` en `laboratorio.py`.

---

## 2. Integración de `ojo-de-dios-ia`

- **Múltiples motores de IA y gestión de llaves (`ojodedios/oraculo/llaves.py`, `motores.py`, `servidor.py`, `index.html`, `programa.js`, `programa.css`, `tests/test_llaves.py`, `tests/test_ventana.py`)**:
  - Soporte en streaming y selección desde la ventana y `--con` para `api` (Anthropic), `gemini`, `grok`, `openai`, `ollama`, `claude` y servidores `compat` (OpenAI-compatible).
  - Almacenamiento local fuera del repositorio (`~/.config/eyeofgod/claves-ia.json`, permisos `0600`) sin volver a exponer secretos por la API.
- **Explicador semántico de Nuclei y control de falsos positivos (`ojodedios/analisis/de_nuclei.py`, `ojodedios/fases/nuclei.py`, `plantillas.py`, `informe/ingles.py`, `reporte.py`, `tests/test_de_nuclei.py`)**:
  - Clasificación en español y en inglés, mapeo CVSS/EPSS/KEV, redacción de secretos en evidencias, fusión diferida de tecnologías detectadas y descarte de hallazgos en sitios *catch-all* / comodín.
- **Exploración recursiva y parámetros (`ojodedios/fases/contenido.py`, `externas.py`, `analisis/parametros.py`, `tests/test_vulns.py`)**:
  - Entrada automática en carpetas descubiertas con `ffuf` respetando límites de profundidad/tiempo y decodificación múltiple (`unquote`) al analizar parámetros.
- **Auditoría SMB de solo lectura (`ojodedios/fases/windows.py`, `externas.py`, `motor.py`, `tests/test_servicios.py`)**:
  - Integración de `netexec` sin pruebas destructivas ni fuerza bruta para enumeración de políticas, grupos y sesiones invitadas en Windows/Samba.
- **Privacidad de repositorio (`tests/test_privado.py`, `.gitignore`, enlace `ojo`)**:
  - Reglas ampliadas en `.gitignore` (`claves-ia.json`, `*.txt`, `*.log` preservando `alcance.ejemplo.txt`, `ojodedios/datos/*.txt` y `ojodedios/firmas/*.txt`) y enlace simbólico `ojo -> eyeofgod`.

---

## 3. Renovación visual 3D y ASCII

- **Panteón y Kratos Joven (`ojodedios/programa/web/dioses.js`, `render.js`, `arte.js`, `gustos.py`)**:
  - Calibración del ojo vivo, la boca con articulación de vocales y separación de Kratos Joven (afeitado) y Nórdico (barba completa) en 3D WebGL y ASCII.
  - Cuatro cinemáticas de entrada disponibles en ambos modos: Tormenta, Eclipse, Forja y Grieta.
- **Ajuste de rendimiento y estabilidad en `arte.js`**:
  - Equilibrio entre nitidez y coste de composición (`DETALLE = 128`, `e = 0.0115`), multiplicaciones directas en `girar()` e histéresis de contorno en `0.75` (medido en Node: ~8,35 ms/cuadro y ~115 celdas cambiadas entre cuadros consecutivos, dentro de los límites de `test_arte.py`).
  - Método `dormir(si)` en el controlador de `Arte` para suspender el `requestAnimationFrame` cuando la vista de informe oculta la escena sin chat abierto.
  - *(Nota de generación de retratos: `taller/retratos.py` requiere `JavaScriptCore`/WebKitGTK 6 para regenerar los retratos estáticos de `ojodedios/datos/retratos.txt` si se compara la silueta píxel a píxel contra la caché pregenerada.)*

---

## 4. Correcciones, optimizaciones y nuevas funciones de esta revisión

### Concurrencia y red
- **`ojodedios/programa/charla.py`**: Añadido cerrojo dedicado `self._datos` para proteger `_turnos`, `turno.dicho`, `turno.error`, `_callar` y `_piensa` sin mantenerlo bloqueado durante `self._hilo.join(5)` ni durante la espera de streaming del motor de IA.
- **`ojodedios/externas.py`**: Añadido `_cerrojo = threading.Lock()` protegiendo las altas, bajas y copias iterables de `_vivos` en `ejecutar()`, `lineas()` y `parar_todo()`.
- **`ojodedios/red.py`**: Lectura de `self._fallos.get(clave, 0)` protegida bajo `self._cerrojo` y optimización de `_Conexion._abrir_tunel()` mediante lectura por bloques con `socket.MSG_PEEK` y `bytearray` sin consumir bytes posteriores al `\r\n\r\n` del túnel TLS (con respaldo byte a byte para sockets simulados sin soporte `flags`).
- **`ojodedios/programa/trabajo.py`**: Desempate determinista en `anteriores()` usando `(c.name, (c / "estado.json").stat().st_mtime_ns)` cuando dos escaneos distintos terminan dentro del mismo segundo.

### Rendimiento y recursos
- **`ojodedios/motor.py`**: Descriptor persistente con búfer por línea (`_bitacora_f`, `buffering=1`) para `peticiones.log`, cerrado en `cerrar()` con reapertura de respaldo únicamente tras cierre (`_cerrado`) para evitar pérdidas en peticiones tardías sin fugas de descriptores (`-W error::ResourceWarning`).
- **`ojodedios/fases/rastreo.py`**:
  - Filtro `_es_binario(r.tipo)` previo a decodificar texto o aplicar expresiones regulares en imágenes, fuentes, audio, vídeo, PDF, archivos comprimidos o WASM (preservando explícitamente `image/svg+xml`).
  - Caché acotada con cerrojo por huella SHA-256 (`_TEXTO_CACHE` y `_JS_CACHE`) para reutilizar extracción de cubos, secretos, paquetes npm y detección de ofuscación en respuestas o paquetes JS repetidos.
- **`ojodedios/programa/servidor.py`**: Caché en memoria `_CACHE_ESTATICOS` para recursos estáticos y paletas CSS.
- **`ojodedios/programa/web/programa.js` + `arte.js`**: Pausa automática del bucle visual con `ojo.dormir(pantalla === "informe" && !se_ve)` al ver un informe a pantalla completa y reactivación inmediata al abrir el chat o volver atrás.

### Nuevas funciones
- **Visor integrado de grafo y descargas desde la barra del informe (`servidor.py`, `index.html`, `programa.js`, `programa.css`)**:
  - Rutas firmadas `/grafo/<id>/<firma>` servidas bajo `POLITICA_INFORME` (con separación de dominio criptográfico respecto a `/informe/`) y alternancia instantánea mediante `#ver-grafo` (`button.ir` desde el panel vuelve correctamente al informe con `#fallo-...`).
  - Botones `SARIF`, `JSON` y `CSV` conectados a `GET /api/exportar?id=...&formato=...` con descarga directa por `Blob`.
- **Filtros rápidos en el panel «Repasar» (`panel.js`, `programa.css`)**:
  - Filtrado en tiempo real por texto libre (título, URL, nota o número corto), gravedad, estado y casilla «Solo nuevos» construido íntegramente en DOM seguro sin `innerHTML`.
- **Lectura en voz alta opcional en el chat (`index.html`, `programa.js`, `programa.css`)**:
  - Botón «Leer en voz alta» (`#voz-leer`) mediante `window.speechSynthesis` (oculto si el navegador no soporta síntesis de voz o si está activado el silencio, sin añadir campos a `Gustos`, leyendo respuestas completas y deteniéndose al pulsar «Callar», activar silencio o cambiar de pantalla).
- **Siembra desde esquemas OpenAPI/Postman (`--semillas` en CLI y carga en ventana)**:
  - `Opciones.semillas` en `motor.py`, `importar.importar_texto()`, `semillas_de()` y `cargar_semillas()` en `importar.py` (admite JSON OpenAPI/Swagger/Postman y listados `METODO URL` o URLs planas).
  - Flag `--semillas FICHERO` en `cli.py` (ignorado con aviso si se usa `--pasivo` para respetar cero tráfico al objetivo).
  - Selector `#semillas-fichero` en «Más opciones» (`index.html`, `programa.js`), validación en `pedido.py` y endpoint `POST /api/importar` en `servidor.py` con límite dedicado de 1 MiB (conservando el tope de 128 KiB para el resto de órdenes).
  - Siembra en `rastreo.py` (`_semillas_para`) acotada estrictamente al alcance y base de cada sitio con origen `esquema`.
- **Auditoría pasiva de JWT (`ojodedios/analisis/firmas.py`, `ojodedios/fases/escondidos.py`)**:
  - `auditar_jwt()` revisa en local los JWT observados detectando referencias externas de clave (`jku`/`x5u`), parámetros `kid` manipulables, secretos en claro en el payload (informando nombres de clave sin exponer el valor ni el token completo, enmascarado con `enmascarar()`) y sesiones con usuario/rol sin campo `exp`.
- **Pruebas nuevas y CI (`tests/test_novedades.py`, `.github/workflows/ci.yml`, `README.md`)**:
  - Añadidas 13 pruebas unitarias y de integración en `tests/test_novedades.py` (incluyendo gemelos sanos para JWT pasivo y validación completa de `/api/exportar`, `/api/importar`, `/grafo/`, túnel CONNECT y bitácora).
  - Ampliado `.github/workflows/ci.yml` con `ojodedios/informe/grafo.js` en `node --check` y la batería de nuevos módulos de prueba.

---

## 5. Verificación realizada y límites del entorno

- **Comprobación de sintaxis JS**: `node --check ojodedios/programa/web/*.js` y `node --check ojodedios/informe/grafo.js` — **OK**.
- **Batería unitaria ampliada (`-W error::ResourceWarning`)**: `tests.test_privado`, `tests.test_escaneo.Entrada`, `tests.test_llaves`, `tests.test_de_nuclei`, `tests.test_exportar`, `tests.test_grafo`, `tests.test_importar`, `tests.test_patrones`, `tests.test_tls`, `tests.test_dns`, `tests.test_red`, `tests.test_despues`, `tests.test_servicios`, `tests.test_vulns`, `tests.test_cli`, `tests.test_gustos`, `tests.test_panteon`, `tests.test_servidor`, `tests.test_charla`, `tests.test_motor`, `tests.test_firmas`, `tests.test_mejoras`, `tests.test_novedades` — **499 de 499 en verde (`OK`, 37 omitidas por ausencia de PyGObject/GTK 4/WebKitGTK 6/JavaScriptCore en el contenedor)**, sin `ResourceWarning`.
- **Pruebas de orden de escaneos (`tests.test_trabajo`)**: **40 de 40 en verde (`OK`)**.
- **Examen de detección (`./eyeofgod examen`)**: **27 de 27 fallos detectados, 0 falsas alarmas** (56 s y 2870 peticiones; 3 comprobaciones de navegador omitidas por entorno sin WebKitGTK).
- **Verificación E2E en navegador Chromium (Playwright con SwiftShader)**:
  - `preview_render.html`: carga correcta de modos 3D 4K / ASCII, intro Grieta y habla (`canvas_ok: True`, `pageerrors: []`, `console_errors: []`).
  - Interfaz web en `Servidor`: apertura de informe, alternancia a `/grafo/`, filtro en `#panel`, regreso al `#fallo-...` del informe, descarga SARIF y carga OpenAPI en `#semillas-fichero` sin errores JS ni de consola (`pageerrors: []`, `console_errors: []`).
- **Suite completa (`python3 -B -m tests`)**: **1380 de 1382 pruebas en 271 clases en verde (`269/271` clases OK en 93 s)**. Solo fallan **2 pruebas preexistentes por limitaciones del entorno contenedor**:
  1. `tests.test_recon.ConNmap.test_nmap_de_verdad_identifica_el_servidor_web` (`'http' not found in 'unknown'`): Nmap 7.94SVN en Ubuntu 24.04 clasifica como `unknown` la respuesta mínima `HTTP/1.1 404 X` de `tests/laboratorio.py::ServidorHTTP`.
  2. `tests.test_vigilar.Vigilar.test_systemd_entiende_los_ficheros` (`Failed to lookup RuntimeDirectory path: No such device or address`): no existe una sesión de usuario systemd en ejecución dentro de la VM/contenedor.
