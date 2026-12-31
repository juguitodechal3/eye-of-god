# Eye of God

Reconocimiento completo de tus objetivos y detección de vulnerabilidades. Escribes una IP o un dominio y te devuelve un informe que dice por dónde empezar y por qué.

Úsalo solo con objetivos tuyos o para los que tengas permiso. Antes de empezar te pregunta de dónde sale ese permiso, y ninguna petición a un objetivo se sale de lo que has escrito, ni siquiera siguiendo una redirección.

## Cómo se ve

| Inicio (modo 3D WebGL 4K) | Inicio (modo ASCII clásico) |
|---|---|
| ![Ventana principal en modo 3D WebGL](capturas/inicio-3d.png) | ![Ventana principal en modo ASCII](capturas/inicio-ascii.png) |

| Personalizar (Panteón y paletas) | Informe y panel Repasar |
|---|---|
| ![Menú Personalizar con los 8 dioses](capturas/personalizar-3d.png) | ![Informe HTML con el panel Repasar y filtros](capturas/informe-panel.png) |

| Grafo interactivo de ataque |
|---|
| ![Grafo de ataque con ruta crítica resaltada](capturas/grafo-ataque.png) |

## Empezar

Hace falta Python 3.12 o posterior en Linux. Para ponerlo en el menú de tu escritorio:

```bash
./eyeofgod instalar
```

Desde entonces sale en el menú como «Eye of God», y en la terminal basta con escribir `eyeofgod`. Solo escribe tres cosas en tu carpeta personal, te dice cuáles y se quitan con `eyeofgod desinstalar`. Si mueves la carpeta del programa, repítelo.

También funciona sin instalarlo: `./eyeofgod` abre la misma ventana.

La ventana necesita PyGObject, GTK 4 y WebKitGTK 6. Si te faltan, se abre en tu navegador. En Arch y derivados se instalan así:

```bash
sudo pacman -S python-gobject gtk4 webkitgtk-6.0
```

### En la ventana

Al abrirla, una tormenta dibuja a Zeus durante unos cuatro segundos, con sus truenos y su música. Puedes escribir desde el principio, y cualquier tecla, clic o giro de la rueda la corta, también el sonido. Si en tu escritorio has quitado las animaciones, no sale.

Escribe una IP o un dominio, o varios separados por espacios. Debajo te dice qué se va a mirar exactamente. Marca por qué puedes mirarlo, elige hasta dónde llegar y pulsa «Escanear».

Si es de un programa de recompensas, pega su dirección y pulsa «Traer sus objetivos»: escribe por ti lo que entra y lo que no. En «Más opciones» decides si además mira todos los puertos, rellena formularios, prueba a cambiar cosas, entra con una o dos cuentas tuyas o parte de un esquema OpenAPI/Postman en JSON. De serie está todo apagado, y las claves no se guardan.

Mientras trabaja ves en qué fase va y lo que encuentra. Si te vas a otra cosa, al acabar te avisa el escritorio. Puedes parar y seguir otro día donde se quedó; si cierras la ventana a medias, te pregunta y también lo guarda. Con uno en marcha puedes poner otros en la cola: van solos, uno detrás de otro, y los que acaban se quedan a la vista. En «Escaneos anteriores» están los informes de los demás, y desde ahí se repiten.

Con un informe abierto tienes botones para alternar entre el informe y el **grafo de ataque**, o descargar directamente los hallazgos en **SARIF**, **JSON** o **CSV**. «Hablar con Zeus» (o con quien hayas elegido) te cuenta lo que ha visto, contesta a lo que le preguntes y puede leer sus respuestas en voz alta si tu sistema tiene síntesis de voz y el sonido no está silenciado. «Repasar» abre un panel al lado:

| Pestaña | Para qué |
|---|---|
| Fallos | Filtrar al vuelo por texto, gravedad, estado o novedades, marcar lo que ya has enviado o lo que era una falsa alarma, escribir notas y copiar el reporte, en español o en inglés |
| Cambios | Qué hay nuevo y qué ya no está desde otro escaneo |
| Nombres | Añadir a tu `/etc/hosts` los nombres que ha encontrado, para abrirlos en tu navegador. Tu sistema te pide la contraseña |
| Vigilar | Repetir ese escaneo solo, cada cierto tiempo |

Ctrl y + o − cambian el tamaño de todo, F11 la pone a pantalla completa y Ctrl+Q la cierra.

### Personalizarla

El botón «Personalizar», o Ctrl y la coma, abre el menú. Lo que cambias se ve al momento y se guarda solo.

| Qué | Entre qué eliges |
|---|---|
| Quién mira | Zeus, Kratos, Poseidón, Hades, Atenea, Odín, Anubis o «Al azar», que trae a uno cualquiera cada vez que abres. Cada uno tiene su cara, sus colores, su música y su golpe |
| Colores | Los suyos o los de otro |
| Cómo se dibuja | ASCII (hecho de letras) o Renderizado (en 3D: giran, abren la boca al hablar y les da la luz de los rayos, también en la intro). El segundo pide más al equipo. Si la tarjeta gráfica no puede, sale su retrato sin relieve |
| Versión de Kratos | Joven (Esparta, afeitado, tatuaje carmesí y arnés) o Nórdico (clásico con barba completa) |
| Intro | 4 cinemáticas (en Renderizado y en ASCII): Tormenta, Eclipse, Forja o Grieta. Y si sale al abrir |
| Letras del dibujo | Código, griego o binario (en modo ASCII) |
| Tormenta | En calma, normal o desatada |
| Sonido | La música, los truenos, un trueno con cada hallazgo mientras escanea y el volumen. O nada |
| Textos | La frase de la intro y la palabra que gira en el halo |
| Quién piensa | Lo que dice el dios al acabar: frases hechas, una IA o que no hable. Más abajo, en «El dios habla» |
| Intro | Si sale al abrir. Desde el menú se puede ver otra vez |

Los informes nuevos y la portada de la terminal salen con el dios y los colores elegidos. Todo queda en `gustos.json`, en la carpeta del programa: si lo borras, vuelve Zeus. En el navegador puede que la intro no suene, porque muchos lo callan todo hasta que pulsas algo.

### En la terminal

Todo se puede hacer también sin ventana, con un fichero de alcance:

```bash
cp alcance.ejemplo.txt acme.txt
```

Edita `acme.txt` con los datos de tu programa y comprueba que dice lo que quieres. Esto no envía nada:

```bash
./eyeofgod alcance acme.txt
```

Y escanea:

```bash
./eyeofgod escanear acme.txt
```

## El fichero de alcance

Dice qué cubre tu permiso. La ventana lo escribe por ti; en la terminal es obligatorio.

| Línea | Qué significa |
|---|---|
| `acme.example` | Ese dominio, sin sus subdominios |
| `*.acme.example` | Todos sus subdominios. Además hace que se busquen |
| `api.acme.example:8443` | Solo ese puerto |
| `https://acme.example/app/*` | Solo esa ruta y lo que cuelgue de ella. Es lo mismo que sin `/*` |
| `203.0.113.0/24` | Un rango de IP, como mucho un /20 |
| `!pagos.acme.example` | Fuera, en todos los puertos. Las exclusiones siempre ganan |
| `!https://acme.example/*/borrar` | Fuera esa ruta y lo que cuelgue de ella, también por `http://`. El `*` vale por cualquier cosa |
| `@programa: Acme` | Nombre del programa y de la carpeta de resultados |
| `@autorizacion: …` | De dónde sale tu permiso. Sin ella solo funciona `--pasivo` |
| `@cabecera: Nombre: valor` | Cabecera que va en todas las peticiones a sitios del alcance |
| `@agente: …` | Cambia el `User-Agent` |
| `@ritmo: 5` | Máximo de peticiones por segundo a cada host |

Lo que va detrás de `#` es un comentario. Se rechazan los alcances que abarcan sitios de otros, como `*.com` o `*.github.io`, y se avisa de las exclusiones que no quitan nada, por si son una errata. Las direcciones internas solo se tocan si las escribes.

Una IP del alcance incluye los sitios que sirva con otros nombres, algo habitual en laboratorios y redes internas. Si redirige a `panel.interno`, su certificado lo menciona o tu `/etc/hosts` se lo da, y el DNS no pone ese nombre en otra parte, también se mira así: siempre conectando a esa IP y con sus mismos límites. `!panel.interno` lo impide. El informe te da la línea de `/etc/hosts` para abrir esos sitios en tu navegador.

## Órdenes

| Orden | Para qué |
|---|---|
| `eyeofgod abrir` | Abre la ventana, igual que `eyeofgod` sin nada más. Con `--navegador` la abre en tu navegador, y se cierra sola 5 minutos después de que cierres la página |
| `eyeofgod instalar` | Pone el programa en el menú de tu escritorio y en tu terminal |
| `eyeofgod desinstalar` | Lo quita de ahí. El programa y los resultados se quedan |
| `eyeofgod escanear ALCANCE…` | Lo recorre todo. Con varios ficheros, uno detrás de otro |
| `eyeofgod continuar CARPETA` | Sigue un escaneo interrumpido y repite las fases que fallaron o se omitieron |
| `eyeofgod informe CARPETA` | Vuelve a generar el informe |
| `eyeofgod vigilar ALCANCE` | Repite el escaneo solo, cada cierto tiempo, y avisa si aparece algo nuevo. Más abajo, en «Vigilar solo» |
| `eyeofgod traer PROGRAMA` | Escribe el fichero de alcance de un programa de recompensas. Más abajo, en «Traer el alcance de un programa» |
| `eyeofgod hosts CARPETA` | Apunta en `/etc/hosts` los nombres que encontró un escaneo para abrirlos en tu navegador. Tu sistema pide la contraseña y el programa no la ve. Con `--ver` solo enseña lo que haría; con `--quitar` borra las líneas de ese programa |
| `eyeofgod alcance ALCANCE [DESTINO…]` | Explica el alcance, o dice si una URL o un host quedan dentro |
| `eyeofgod herramientas` | Qué herramientas externas tienes y qué aporta cada una |
| `eyeofgod examen` | Le pone nota al programa: lo suelta contra una web de mentira, de tu equipo, con fallos conocidos, y dice cuáles caza |

Ctrl+C guarda lo hecho, genera un informe parcial y te da la orden para seguir. `continuar` usa la copia del alcance que hay en la carpeta de resultados: si el programa cambia sus reglas a mitad de un escaneo, cambia esa copia.

Opciones de `escanear`:

| Opción | Efecto |
|---|---|
| `--pasivo` | Solo fuentes públicas: no envía nada al objetivo |
| `--profundo` | Todos los puertos en vez de los 176 habituales, o los 1000 más comunes si hay más de 8 equipos. También más páginas y diccionarios grandes. Puede tardar horas |
| `--todos-los-puertos` | Los 65 535 puertos TCP de cada equipo, sin lo demás del modo profundo. En la ventana es lo que se hace siempre con un laboratorio: tarda menos de un minuto por máquina |
| `--ritmo N` | Peticiones por segundo a cada host, también las de nuclei y ffuf. Son 10 si no dices nada; el `@ritmo` del alcance es un tope |
| `--hilos N` | Tareas a la vez, 20 si no dices nada |
| `--solo FASES`, `--sin FASES` | Elige fases, separadas por comas |
| `--sin-externas` | No usa ningún otro programa: ni nmap, ni nuclei, ni smbmap… |
| `--sin-oast` | nuclei no usa servidores de terceros para detectar fallos a ciegas |
| `--escucha IP[:PUERTO]` | Una dirección de tu equipo a la que el objetivo puede llamar. Con ella se ve si el servidor visita la dirección que le den (SSRF). En un laboratorio o por VPN no hace falta: se sabe sola |
| `--formularios` | Rellena y envía los formularios de escribir algo para buscar fallos; el sitio puede quedarse con mensajes de prueba, y el informe dice dónde. Nunca los de pagar, borrar, entrar o cambiar datos de una cuenta |
| `--tocar` | Para laboratorios: prueba también a cambiar cosas, como subir ficheros. Solo en equipos de redes privadas; a los de internet no les hace nada aunque lo pidas. La máquina puede quedarse con ficheros de prueba, y el informe dice dónde |
| `--cuenta SITIO` | Entra con una cuenta tuya y mira lo que solo se ve dentro. Te pide el usuario y la contraseña, o la cookie de tu navegador, y no las guarda en ningún sitio. Ponla dos veces, con dos cuentas tuyas, y además comprueba si una llega a lo de la otra |
| `--diccionario FICHERO` | Rutas que probar con ffuf, en la raíz y dentro de cada carpeta que aparezca. Si no, la lista `common.txt` de SecLists |
| `--semillas FICHERO` | Rutas iniciales desde un esquema OpenAPI/Postman en JSON o un fichero de URLs (una por línea); no se envía nada si usas `--pasivo` |
| `--proxy URL` | Pasa el tráfico web por Burp o similar, por ejemplo `http://127.0.0.1:8080` |
| `--resolvers IPS` | Servidores DNS, o un fichero con uno por línea |
| `--salida CARPETA` | Dónde guardar los resultados, `resultados` si no dices nada |

## Qué hace cada fase

| Fase | Qué busca |
|---|---|
| `pasivo` | Subdominios y URL antiguas en 9 fuentes públicas |
| `dns` | Qué nombres existen, con diccionario y variaciones de los conocidos. CNAME colgantes, transferencias de zona, correo suplantable |
| `puertos` | Puertos TCP abiertos, servicios que no deberían estar en internet y cuáles atienden sin contraseña. Por UDP pregunta a 16 servicios en su propio idioma (SNMP, TFTP, IKE, IPMI, NTP…): solo cuentan los que contestan. Avisa si una IP no da señales de vida. No toca las IP de una CDN o de un proveedor, y descarta los puertos que abre tu propio router, VPN o proxy. Con nmap, además, unos 85 guiones suyos que solo preguntan, y si hay EternalBlue, Heartbleed o cifrados rotos |
| `servicios` | Habla con lo que no es una web, sin cuenta y sin probar contraseñas. Bases de datos y pantallas sin llave (MongoDB, PostgreSQL, MySQL, VNC, X11, JDWP). Carpetas y ficheros a la vista (SMB, NFS, FTP, rsync), con los sospechosos primero. De un Windows: cómo se llama, qué versión es, si obliga a firmar, si acepta SMB 1, sus usuarios, grupos y equipos (LDAP, SMB, SNMP) y qué cuentas dan el resumen de su contraseña por Kerberos. Contraseñas escritas en descripciones o en los argumentos de un programa. Correo que reenvía de cualquiera. Y si el equipo lleva su propio DNS, le pregunta por más nombres. En las redes privadas abre además los ficheros delicados que cualquiera puede leer, si son pequeños, y busca contraseñas dentro; en internet solo los señala |
| `web` | Tecnologías y versiones, cortafuegos, certificados y huella del icono de cada sitio. Si una aplicación calla su versión en la portada pero la publica en otra ruta, se la pregunta. Agrupa los que son iguales. En una IP que sirve nombres que el DNS no conoce, busca con un diccionario otros que no anuncie |
| `rastreo` | Recorre cada sitio y lee su JavaScript: rutas, parámetros, formularios, secretos y nombres nuevos |
| `navegador` | Abre la portada y algunas páginas más de cada sitio en un navegador de verdad, que ni se ve ni se oye: les hace una foto, apunta las direcciones que solo pide el JavaScript y busca en su propio código XSS y direcciones que cambian todos los objetos de la página (*prototype pollution*). Empieza por las páginas que llevan un código distinto. Los XSS que encuentran otras fases también se prueban ahí, así que los que salen como confirmados se han ejecutado de verdad. No pulsa nada. Necesita lo mismo que la ventana |
| `contenido` | Ficheros y consolas públicos sin querer (`.git`, `.env`, copias, Actuator, GraphQL…) y rutas que nadie enlaza. En un laboratorio o en tu red, y en cualquier sitio con `--profundo`, prueba además un diccionario grande con ffuf y entra en cada carpeta que aparece, hasta tres niveles: como mucho 20 carpetas y 10 minutos por sitio (80 y una hora con `--profundo`), y si queda algo sin mirar lo dice. Si hay una API de GraphQL que enseña su mapa, lanza sus consultas (nunca un cambio) y avisa de las que dan datos de personas a cualquiera |
| `puertas` | Páginas que contestan «prohibido» (401 o 403) y se abren escribiendo la dirección de otra forma, con una cabecera que dice venir de dentro o por una versión vieja de la API. Solo pide páginas |
| `escondidos` | Parámetros que la web entiende y ningún enlace lleva (unos 400 nombres por página, con GET y valor 1), cookies de sesión sin proteger, JWT revisados en local (`jku`/`x5u`, `kid`, secretos en claro o falta de `exp`) y JWT, sesiones de Flask o cookies de Express firmadas con una clave conocida; todo el análisis de firma y JWT se calcula aquí, sin mandar nada |
| `vulns` | XSS reflejado, inyección SQL por error, inyección en plantillas y en cabeceras, redirección abierta, lectura de ficheros, CORS, cabecera Host, cachés que se pueden envenenar, código que se carga de un dominio sin dueño y toma de subdominios |
| `ciegas` | Lo que no da error: inyección SQL, NoSQL, de órdenes del sistema y de código que solo se nota en que la página cambia o en que tarda lo que se le pide; también en cabeceras y cookies. No extrae ni escribe nada |
| `llamadas` | Fallos que hacen que el servidor llame a otro sitio. Pone en cada parámetro una dirección de tu equipo y mira si la abre (SSRF), si obedece a lo que apunta en su registro (Log4Shell) y, con `--formularios`, si lo enviado se ejecuta en el navegador de quien lo lee después (XSS a ciegas). En un laboratorio o por VPN escucha el propio programa; en internet lo hace nuclei, o tu equipo con `--escucha` |
| `cuentas` | Solo con `--cuenta`. Entra una vez con cada una, sin probar más contraseñas, busca los mismos fallos en las páginas que solo se ven dentro, abre con una cuenta lo que es de la otra y mira si una caché le enseña su página a cualquiera. Si la sesión es un JWT, prueba si el servidor lo acepta sin firma o con otra; los datos de dentro no se cambian. Nunca abre lo que parezca borrar, cancelar o salir |
| `cves` | CVE de las versiones detectadas, en NVD y OSV: cuáles se explotan ya, cuáles tienen exploit publicado y qué probabilidad hay de que se usen en un ataque (EPSS) |
| `tocar` | Solo con `--tocar`, y solo en redes privadas: sube ficheros por los formularios y con PUT y mira si el servidor los ejecuta. Lo que sube solo multiplica dos números, lo borra si puede y, si no, apunta dónde ha quedado. Con esa opción, además, la fase de servicios prueba a escribir en los FTP y en las carpetas de Windows, y nuclei pasa al final las plantillas que dejan rastro. Nunca las que borran, apagan, cambian claves o las prueban a lo bruto |
| `paquetes` | Mira con qué paquetes de npm está hecho cada sitio (mapas de fuentes, JavaScript y `package.json`) y avisa si alguno no es de nadie: quien lo registre puede meter su código dentro. La herramienta no registra ninguno |
| `nuclei` | Unas 9 500 plantillas de la comunidad, si tienes nuclei. Van por tandas: primero las que encajan con lo encontrado, después las graves y al final el resto, así que lo importante sale en el primer minuto. Las de WordPress y Joomla solo se pasan donde puede haberlos, y las de servicios, a los puertos abiertos. De cada resultado dice qué es, por qué importa, qué contestó el sitio, qué mirar después y cómo se arregla. Si el sitio contesta lo mismo a una dirección inventada, avisa de que puede ser una falsa alarma. A 10 peticiones por segundo, cuenta con unos 25 minutos por sitio; en un laboratorio, con 2 |

## Después del escaneo

En la ventana está todo en «Repasar». En la terminal, cada fallo lleva un número corto, como `a1b2c3`: sale en el informe, y basta con sus primeras cifras.

| Orden | Para qué |
|---|---|
| `eyeofgod marcar CARPETA NUMERO reportado` | Apunta que ya lo has enviado. Con `falso` se aparta al final del informe y deja de contar; con `nada` se quita la marca. `--nota "texto"` guarda lo que quieras recordar. Sin número, enseña lo marcado. Vale para todos los escaneos de ese programa |
| `eyeofgod comparar CARPETA` | Qué hay nuevo y qué ya no está desde el escaneo anterior. Con dos carpetas, compara esas dos. Lo que no se ha vuelto a mirar se dice aparte: que no salga no quiere decir que esté arreglado |
| `eyeofgod reporte CARPETA NUMERO` | Escribe el fallo listo para pegar en HackerOne, Bugcrowd y similares, con los pasos para repetirlo. Con `--ingles`, en inglés, también los pasos y la prueba. La gravedad CVSS es orientativa: revísala. Las cookies y claves de la orden salen tapadas |
| `eyeofgod exportar CARPETA` | Exporta los hallazgos con `--formato sarif` (por defecto, compatible con GitHub Security), `json` o `csv`. Con `--salida FICHERO` los guarda con permisos 600 |
| `eyeofgod grafo CARPETA` | Escribe `grafo.html`: subdominios, IP, puertos, sitios y fallos en un dibujo que se mueve y se acerca, con lo más grave junto al centro. Tiene buscador, un filtro para ver solo lo que lleva a un fallo y el camino hasta el peor. Va en un solo fichero, sin pedir nada a la red |
| `eyeofgod importar FICHERO` | Saca hosts, métodos, rutas y parámetros (también los que van en el cuerpo) de un esquema OpenAPI/Swagger o de una colección de Postman v2, los dos en JSON. Lo que dependa de una variable que no se sabe sale como `{id}`, y si es el sitio, como `objetivo.invalid`. `--salida` guarda la lista |

En la ventana de inicio también tienes **perfiles rápidos** (*Rápido*, *Bug Bounty*, *Laboratorio* y *Auditoría*) que rellenan permiso, modo, ritmo y opciones de un clic. *Rápido* no rellena por qué puedes mirarlo: eso lo tienes que decir tú.

### El dios habla

```bash
eyeofgod preguntar resultados/acme/2026-12-30_120000 "¿por dónde empiezo?"
```

`eyeofgod preguntar CARPETA` a secas cuenta lo más grave, los CVE que importan y qué opina de los ficheros sospechosos. De serie contesta con frases hechas y nada sale del equipo. En «Personalizar», o con `--con` para una sola vez, eliges quién piensa por él:

| `--con` | Quién piensa | Adónde va el resumen |
|---|---|---|
| `reglas` | Nadie: frases hechas | A ningún sitio |
| `claude` | El programa Claude Code de este equipo, con tu cuenta | A Anthropic, y gasta de tu plan |
| `api` | Claude con tu clave, que se saca en `platform.claude.com`. Si tienes el paquete `python-anthropic`, también vale entrar con `ant auth login` ([programa `ant`](https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart)) | A la API de Anthropic, que se paga aparte. Guarda lo enviado 30 días |
| `gemini` | Gemini con tu clave, que se saca en `aistudio.google.com/apikey` | A Google. Con una clave gratis puede leerlo y usarlo para mejorar sus productos; con una de pago, no |
| `grok` | Grok con tu clave, que se saca en `console.x.ai` | A xAI, que se paga aparte |
| `openai` | Los modelos de OpenAI con tu clave, que se saca en `platform.openai.com/api-keys` | A OpenAI, que se paga aparte |
| `ollama` | Un modelo que tengas en Ollama | A ningún sitio |
| `compat` | Cualquier otra API que hable como la de OpenAI (Groq, OpenRouter, LM Studio, vLLM…), con su dirección y, si la pide, su clave | Al servidor que indiques |

La clave se pega en «Personalizar», en «¿Quién piensa lo que dice?»: elige la IA, pégala y pulsa «Guardar y probar». Se guarda en `~/.config/eyeofgod/claves-ia.json`, fuera de la carpeta del programa y con permiso de lectura solo para ti; no se cifra, no se vuelve a enseñar y solo se envía a su dueño. «Quitar la clave» la borra. En la terminal también valen las variables `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `XAI_API_KEY` y `OPENAI_API_KEY`, y para `compat`, `EYEOFGOD_IA_URL`, `EYEOFGOD_IA_CLAVE` y `EYEOFGOD_IA_MODELO`. Si hay una guardada, gana la guardada.

Antes de que nada salga se tapan las contraseñas y claves encontradas, y se cambian los dominios, las direcciones, los correos y los usuarios. El principio de los nombres (`dev`, `correo`…) y lo que llevan escrito los ficheros sospechosos sí va, porque sin eso no puede opinar. Una IA se equivoca: comprueba lo que diga antes de darlo por bueno.

### Vigilar solo

```bash
eyeofgod vigilar acme.txt --cada 1d
```

Repite el escaneo él solo cada día y te avisa en el escritorio **solo si aparece un fallo nuevo**. `--cada` admite 1h, 2h, 3h, 4h, 6h, 8h, 12h, 1d y 7d. Si el equipo estaba apagado a esa hora, lo hace al encenderse. Para que avise también en Discord, Slack, Telegram u otro sitio, dile adónde al encenderlo: `EYEOFGOD_WEBHOOK=https://… eyeofgod vigilar acme.txt` (y `EYEOFGOD_TELEGRAM_CHAT` con el número del chat, si es Telegram). El aviso dice cuántos fallos y el más grave, nunca direcciones.
Usa un temporizador de systemd de tu usuario, sin permisos de administrador: escribe dos ficheros (y un tercero, que solo puedes leer tú, si le has dicho dónde avisar fuera), dice cuáles, y `eyeofgod vigilar acme.txt --dejar` los borra. `eyeofgod vigilar` a secas enseña qué se vigila y cuándo toca.
Nunca envía formularios ni hace pruebas que cambien cosas. El aviso lo manda `escanear --avisar`, que también puedes usar tú.

### Traer el alcance de un programa

```bash
eyeofgod traer https://hackerone.com/security
```

Lee los objetivos que publica un programa de HackerOne, Bugcrowd, Intigriti o YesWeHack y los escribe en un fichero de alcance, con lo excluido ya quitado. `--salida` elige el nombre; nunca pisa uno que exista.
Ábrelo antes de usarlo. Si el programa excluye cosas con frases («los demás subdominios de…»), el permiso queda sin poner y no se escanea hasta que las añadas y quites la almohadilla. Las normas del programa están en su página, no en el fichero.

## Resultados

Cada escaneo deja su carpeta en `resultados/<programa>/<fecha>/`, legible solo por tu usuario. Los de la ventana van a la carpeta `resultados` del programa; los de la terminal, a la de la carpeta donde estés:

| Fichero | Contenido |
|---|---|
| `informe.html` | El informe. Se abre sin conexión |
| `informe.md` | Lo mismo en texto, para notas o para redactar un reporte |
| `secretos.jsonl` | Los secretos encontrados, completos. En el resto de ficheros salen tapados: no compartas este |
| `ficheros/` | Copia de los ficheros delicados que se han abierto. Llevan contraseñas de verdad: no la compartas |
| `fotos/` | Cómo se ve cada sitio. También van dentro del informe |
| `subdominios.txt`, `sitios.txt`, `urls.txt` | Listas para pasárselas a otras herramientas |
| `peticiones.log` | Cada petición web, con su hora, por si el programa te pregunta qué hiciste. No incluye las que hacen otros programas, como nmap o nuclei |
| `registro.log` | Errores internos |
| `estado.json` | Todos los datos |

Si repites el escaneo de un programa, el informe marca lo que ha aparecido desde el anterior.

Cada hallazgo dice cuánto te puedes fiar: «Confirmado» es que la herramienta lo demostró; «Probable», que hay indicios fuertes; «Por revisar», que puede ser un falso positivo. Debajo están los pasos para repetirlo: una orden que copiar en la terminal, o qué abrir y qué escribir. Hazlo siempre antes de reportar.

Si el objetivo está en internet, también dice si ese tipo de fallo se suele pagar en los programas de recompensas. Es lo corriente, no una regla: manda lo que digan las del tuyo. Cuando el sitio publica un `security.txt`, salen a quién se avisa y sus reglas. Y en las pistas hay búsquedas ya escritas (GitHub, Google, Wayback Machine…) para seguir a mano: se abren en tu navegador y solo si las pulsas.

## Herramientas opcionales

Si están instaladas, se usan. nmap pone nombre y versión a los servicios, ffuf prueba diccionarios grandes de rutas y entra en las carpetas que encuentra, subfinder encuentra más subdominios y nuclei añade miles de comprobaciones. smbmap, smbclient y enum4linux-ng sacan las carpetas, los ficheros y los usuarios de un Windows o un Samba, y rsync lista los suyos. netexec, que es el CrackMapExec de ahora, repasa lo mismo y añade los grupos y la política de contraseñas: solo mira, sin cuenta y como invitado. No prueba contraseñas, no vuelca claves y no ejecuta nada en el equipo. En BlackArch y Athena:

```bash
sudo pacman -S nmap ffuf subfinder nuclei seclists smbmap smbclient enum4linux-ng netexec rsync
```

En otros sistemas, nuclei necesita que le bajes sus plantillas: `nuclei -update-templates`.

## Lo que no hace

- **No aprovecha los fallos.** Nada de fuerza bruta ni denegación de servicio. Tampoco envía formularios si no se lo pides con `--formularios`, ni sube nada sin `--tocar`, y se salta los enlaces que parecen borrar algo o cerrar la sesión.
- **No encuentra todo.** La lógica de negocio sigue siendo cosa tuya. Los permisos entre usuarios solo los mira si le das dos cuentas, y el XSS almacenado, con `--formularios`. El informe te deja los parámetros más prometedores para cada tipo de fallo.
- **No abre en el navegador todas las páginas.** Solo unas cuantas de cada sitio, porque tarda. En las demás no ejecuta el JavaScript: lee su código y saca las rutas escritas en él. Si está ofuscado no puede, y te lo dice.
- **Los CVE salen del número de versión.** Las distribuciones corrigen fallos sin cambiarlo, así que un servicio que se anuncia como paquete de Ubuntu, Debian o similar pesa menos en el informe. En cambio, una aplicación que dice su propia versión y arrastra un CVE crítico que ya se explota sale como probable. Probable no es demostrado: compruébalo.
- **En un laboratorio abre un puerto en tu equipo**, solo mientras escanea y solo en la dirección por la que llegas a él, para saber si el objetivo le llama. Contesta siempre lo mismo y no guarda nada de lo que le mandan. Si tu cortafuegos no deja entrar a nadie, los fallos que se notan así no se ven.
- **Las plantillas de nuclei son de terceros.** Se descartan las que crean, suben, cambian o borran algo, las de fuerza bruta y las de denegación de servicio, por lo que dicen de sí mismas y por lo que contienen, pero alguna puede escaparse. Otras demuestran una ejecución remota lanzando una orden inofensiva, como `id`. Si tu programa no lo admite, usa `--sin nuclei`. Todo lo que envía nuclei pasa por un proxy propio que aplica tu alcance, y no va a sitios con rutas excluidas.

## Quién más se entera

- Las 9 fuentes públicas (crt.sh, Cert Spotter, HackerTarget, RapidDNS, urlscan, AnubisDB, subdomain.center, Wayback Machine y Common Crawl) reciben el dominio. Con subfinder, también las suyas. Los nombres que solo existen dentro de una red, como los `.local` o los `.htb`, no se les cuentan.
- Tu servidor DNS recibe todos los nombres que se prueban, y Team Cymru las IP, para saber de quién son.
- `eyeofgod traer` pide la lista a HackerOne o, para las demás plataformas, a un repositorio público de GitHub (`arkadiyt/bounty-targets-data`). No les dice quién eres, y solo ocurre cuando lo pides tú.
- Al abrir una página en el navegador se pueden pedir bibliotecas de JavaScript a 8 repositorios públicos (cdnjs, jsDelivr, unpkg y parecidos), como hace cualquiera que la visite. Lo demás que esté fuera de tu alcance no se carga. Con `--sin navegador` no se abre ninguna.
- NVD y OSV reciben solo productos y versiones; FIRST (EPSS), solo números de CVE; npm, solo nombres de paquetes que ya se ven en el código de los sitios. Ninguno recibe el objetivo.
- Verás conexiones a `192.0.2.1`, que no está en tu alcance. Es una dirección de documentación, sin dueño: si ahí se abre un puerto, lo abre tu propia red y no se le apunta al objetivo.
- Anthropic, Google, xAI, OpenAI o la API que indiques, solo si en «Personalizar» o con `--con` eliges que piense esa. Antes de enviar nada se tapan las claves y se cambian los nombres.
- Los servidores de OAST de nuclei reciben las respuestas de las pruebas a ciegas, que pueden llevar el nombre interno del equipo que falla. Con `--sin-oast` no se usan, y en un laboratorio tampoco: sus máquinas no tienen salida a internet.

## Pruebas

```bash
python3 -m tests
```

Levanta una empresa ficticia con fallos, sitios sanos y trampas en tu máquina. No sale a internet, y las ventanas que abre ni se ven ni se oyen.

## Dibujos, sonido y letra

Están hechos para este programa y salen de código, sin ficheros de nadie:

| Qué | De dónde sale |
|---|---|
| Los dioses en movimiento (ASCII) | `ojodedios/programa/web/dioses.js` y `arte.js` |
| Los dioses y la intro renderizados | `ojodedios/programa/web/render.js` |
| Los del informe y la terminal | `python3 taller/retratos.py`, que los retrata |
| La música y los truenos | `ojodedios/programa/web/sonido.js`, que los calcula al abrir |
| Lapidaria, la letra de los titulares | `python3 taller/letra.py`, que la dibuja |

Kratos es un personaje de God of War, de Sony. Aquí está esculpido letra a letra para uso personal.

## Licencia

Distribuido bajo la [licencia MIT](LICENSE). Úsalo únicamente en activos propios o con autorización expresa por escrito.

