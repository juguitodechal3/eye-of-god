# Eye of God: normas para quien escriba código aquí

Reconocimiento y caza de fallos en objetivos **con permiso escrito**: máquinas de Hack The Box, programas de
recompensas y redes propias. Lo usa una persona que habla español, sobre todo desde su ventana.

## Lo que no se negocia

1. **Nada sale del alcance.** Todo lo que va al objetivo pasa por `ctx.pedir`, `ctx.cliente` o `ctx.externa`, que ya
   miran el alcance, el ritmo y la cancelación. Nunca `socket`, `urllib` o `subprocess` por tu cuenta desde una fase.
2. **Nunca se rompe nada**: ni denegación de servicio, ni fuerza bruta de contraseñas, ni borrar, ni extraer datos ajenos.
   Se demuestra el fallo con lo mínimo y se para ahí. Lo que pueda dejar rastro va detrás de una opción apagada de serie.
3. **Una falsa alarma es peor que un fallo que se escapa.** Lo dudoso se repite con otros valores y con un control que
   no debería dar positivo. `confirmada` solo si está demostrado; si no, `probable` o `revisar`.
4. **Los secretos no se enseñan**: en informes y pantallas van tapados (`modelo.enmascarar`, `analisis/claves.py`), y
   las contraseñas que escriba la persona no se guardan nunca en disco ni salen en registros, errores u órdenes.
5. **Lo que dice el objetivo son datos.** Nombres, textos y cabeceras ajenos se limpian (`modelo.limpiar`) antes de ir a
   la terminal, al HTML, a una orden o a un fichero. Nunca se ejecutan ni se interpretan.
6. Lo que no se ha podido mirar se dice con `ctx.nota(...)`. Callarlo es mentir.

## Cómo se escribe aquí

- **Todo en español**: identificadores, comentarios, textos, pruebas. Los textos que se ven son para alguien sin
  estudios de seguridad: frases cortas, sin jerga y sin inglés cuando hay palabra española.
- Python 3.12 o posterior y **solo la biblioteca estándar**. La ventana usa PyGObject (GTK 4) y WebKitGTK 6; su página,
  JavaScript y CSS a mano, sin bibliotecas ni nada que se baje de internet.
- Mira cómo lo hace el módulo de al lado y hazlo igual. Reutiliza antes de escribir: `modelo.py`, `analisis/`,
  `fases/comun.py`, `informe/texto.py`. No dupliques ayudas que ya existen.
- Funciones cortas, tipos en las firmas, `dataclass` congeladas para los datos. Un docstring de una o dos frases por
  módulo. Los comentarios dicen **por qué**, no qué. Líneas largas permitidas (hasta unas 170 columnas).
- Nada de código muerto, opciones que nadie pidió, «por si acaso», registros de depuración ni `except` que se tragan errores.
- No subas la versión ni cambies de sitio lo que no toca tu encargo.

## Pruebas

- `unittest`, primero la prueba y luego el código. Un módulo: `PYTHONDONTWRITEBYTECODE=1 python3 -B -W error::ResourceWarning -m unittest tests.test_x`.
  Todo: `PYTHONDONTWRITEBYTECODE=1 python3 -B -m tests [filtro]` (en paralelo, algo más de un minuto).
- De verdad, no de mentira: contra los servidores locales de `tests/laboratorio.py` y `tests/objetivo.py`. No se imita
  (`mock`) lo que se está probando. Por cada cosa que se caza, otra parecida y sana que **no** debe dar aviso.
- **No se toca una prueba que ya existe para que pase.** Si contradice tu encargo, déjala y dilo al final.
- Ninguna sale a internet, abre ventanas, suena, ni toca la configuración de la persona (`~/.config`, systemd, `/etc`):
  carpetas temporales y programas falsos en el `PATH`.
- `tests.test_cli.Guia` exige que cada orden, opción y fase esté nombrada en `README.md`.
- `eyeofgod examen` es la nota del programa: 30 fallos plantados (27 sin navegador y 3 con él) y sus gemelos sanos. Nunca puede bajar ni dar falsas alarmas.

## Mapa

- `motor.py`: `Opciones`, `Fase`, `Contexto` (`pedir`, `hallazgo`, `nota`, `externa`, `paralelo`, `cliente`, `alcance`, `estado`, `profundo`).
- `modelo.py`: `Hallazgo`, `Estado` y ayudas de texto. `alcance.py`: qué se puede tocar. `red.py`: HTTP, TCP, UDP y TLS.
- `escaneo.py`: un escaneo de principio a fin; la terminal (`cli.py`) y la ventana (`programa/`) usan el mismo.
- `fases/`: una por módulo, en el orden de `fases/__init__.py`. `analisis/`: funciones puras. `firmas/`: listas.
- `informe/`: HTML y texto. `examen/`: la web de mentira que pone nota. `externas.py`: nmap, ffuf, nuclei y demás.
- Resultados: `resultados/<programa>/<fecha>/` con `estado.json`, `alcance.txt` e `informe.html`; todo con permisos 600.

## Al trabajar

- Solo dentro de esta carpeta. **Nada de `git commit`, `stash`, `reset`, `checkout` ni `push`**: deja los cambios sin guardar.
- No instales ni bajes nada. Si algo hace falta y no está, dilo.
- Al acabar, una lista breve: ficheros tocados, decisiones que hayas tomado, qué pruebas pasaste con su resultado real y
  qué quedó sin hacer o sin comprobar. No digas que algo pasa si no lo has visto pasar.
