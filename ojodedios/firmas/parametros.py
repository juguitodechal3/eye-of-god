"""Nombres de parámetros que muchas webs entienden aunque ningún enlace los enseñe.

Se mandan por GET y con valor 1: fuera los que hacen algo (borrar, guardar, reiniciar, salir…).
"""

NOMBRES = tuple(dict.fromkeys("""
debug test admin source file page url id user token key redirect next return callback jsonp lang language locale format type mode view template theme style layout preview draft edit show display hide all full verbose trace
dbg debugger debugmode debug_mode isdebug is_debug depurar pruebas prueba testing tests dev develop development devmode dev_mode developer internal staging env environment config configuration conf cfg settings setting option options
opts flags flag feature features beta alpha experiment experimental ab variant toggle enabled enable profiler profile profiling xdebug xdebug_session_start xdebug_profile explain stats status info phpinfo version ver v build release
isadmin is_admin administrator superuser root su sudo role roles group groups permission permissions perm perms access level priv privilege owner staff moderator member premium vip auth authenticated authorization login loggedin
logged_in username usuario usr uname userid user_id uid account account_id accountid acct customer customer_id client client_id cliente cuenta email mail correo phone name nombre first_name last_name fullname nick handle
password pass passwd pwd clave secret api_key apikey api-key access_token accesstoken auth_token session sessionid session_id sid sess jwt csrf csrf_token nonce hash sig signature sign code otp pin
redirect_uri redirect_url redirecturl redirect_to redir return_url returnurl return_to returnto returnpath goto go to target dest destination destino continue forward out link href uri urls path ruta location ref referer referrer
origin from site domain host hostname port ip proxy endpoint api api_url service server remote fetch load open read include inc require module mod plugin component controller method func function fn call handler
filename filepath file_path file_name fichero archivo files folder dir directory doc document documento docs attachment download descargar image img image_url picture photo avatar logo icon media video audio upload src data content
contenido body text texto html xml json yaml csv pdf raw plain output out_format outformat export print pretty indent charset encoding compress minify cache nocache no_cache refresh ttl expires expand embed fields field columns column col
select include_deleted deleted archived hidden private public visible unpublished published active inactive pending state filter filters filtro where q query search s keyword keywords term terms buscar busqueda find match regex pattern
sort sortby sort_by order orderby order_by orden dir_order asc desc direction limit offset start end begin count size per_page perpage page_size pagesize pagina pag p page_id pageid num number no n max min range top skip cursor after before since
until date fecha day month year time timestamp from_date to_date category categoria cat cat_id category_id tag tags topic section seccion item item_id itemid product product_id productid producto sku article article_id post post_id postid
entry news noticia story comment comment_id thread message message_id msg mensaje notice error err errors warning success alert title titulo subject description label caption note reason event event_id action act do op operation task job
job_id process step stage phase tab panel widget block frame iframe window popup modal ajax xhr async partial fragment mobile app platform os device browser agent channel campaign promo coupon discount price amount total qty quantity currency
invoice invoice_id factura order_id orderid pedido payment country city region zone zona state_id lat lng lon address zip project project_id repo branch commit revision rev diff log logs logfile log_level loglevel report reports reporte
dashboard console shell cmd command exec ping system node cluster db database table tabla schema sql graphql params param args arg value val valor var vars object obj resource model entity record row rows list array index idx x y z a b c d
e f g h i j k l m r t u w hack bypass override force skip_auth noauth no_auth anonymous guest demo sandbox mock fake simulate dry_run dryrun wsdl swagger openapi metadata meta schema_only sourcemap map
""".split()))
