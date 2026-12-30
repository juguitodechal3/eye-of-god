"""Claves de firmar que vienen en los ejemplos, en las guías o de fábrica, y que alguien dejó puestas."""

CLAVES = tuple(dict.fromkeys("""
secret Secret SECRET secretkey secret_key secret-key secretKey SecretKey SECRET_KEY SECRETKEY mysecret my_secret my-secret mySecret mysecretkey my_secret_key my-secret-key mySecretKey
supersecret super_secret super-secret superSecret supersecretkey super_secret_key super-secret-key topsecret top_secret top-secret verysecret verysecretkey secret123 secret1234 secret1 s3cr3t s3cret
your-256-bit-secret your-384-bit-secret your-512-bit-secret your-secret-key your_secret_key your-secret your_secret yoursecret yoursecretkey your_jwt_secret your-jwt-secret a-string-secret-at-least-256-bits-long
a-valid-string-secret-that-is-at-least-512-bits-long-which-is-very-long jwt jwtsecret jwt_secret jwt-secret jwtSecret JWT_SECRET JWTSECRET jwtkey jwt_key jwt-key jwt_secret_key jwt-secret-key JWT_SECRET_KEY jwtSecretKey
jwtPrivateKey jwtpassword token tokensecret token_secret token-secret TOKEN_SECRET access_token_secret ACCESS_TOKEN_SECRET accesstokensecret refresh_token_secret REFRESH_TOKEN_SECRET auth authsecret auth_secret auth-secret
AUTH_SECRET NEXTAUTH_SECRET nextauth_secret session sessionsecret session_secret session-secret SESSION_SECRET sessionkey sess cookie cookiesecret cookie_secret cookie-secret COOKIE_SECRET cookieparser cookie-parser
changeme change_me change-me ChangeMe CHANGEME CHANGE_ME changethis change_this change-this changethissecret change_this_secret changeit replaceme replace_me replace-me fixme FIXME todo TODO placeholder
password Password PASSWORD passw0rd password1 password123 Password123 p@ssw0rd P@ssw0rd pass pass123 passphrase admin admin123 administrator root toor letmein qwerty qwerty123 welcome welcome1 iloveyou dragon monkey
123 1234 12345 123456 1234567 12345678 123456789 1234567890 0123456789 0123456789abcdef 0123456789abcdef0123456789abcdef 00000000 000000 111111 abc abc123 abcd1234 abcdef abcdefg abcdefgh a b x test Test TEST tests
test123 test_secret test-secret testsecret testing testkey test_key test-key example example_key example-secret example_secret demo demo123 sample dev develop development dev_secret dev-secret devsecret dev-secret-key
dev_secret_key devkey dev-key local localhost staging stage prod production default defaultsecret default_secret default-secret default-secret-key key Key KEY mykey my_key my-key privatekey private_key private-key private
public publickey signature signingkey signing_key signing-key signkey hmac hmac-secret hs256 hs256-secret HS256 sha256 salt mysalt pepper encryption_key encryptionkey app appkey app_key app-key appsecret app_secret app-secret
APP_SECRET APP_KEY application myapp my-app server serversecret api apikey api_key api-key apisecret api_secret api-secret API_SECRET backend frontend web website node nodejs express express-secret flask flask-secret flask_secret
flask_secret_key django django-insecure rails laravel spring springboot react angular vue nest nestjs python php java golang ruby docker kubernetes foo bar foobar foobarbaz baz hello helloworld hello-world hello_world HelloWorld
world shhh shhhh shhhhh shhhhhh shhhhhhared-secret shared-secret shared_secret sharedsecret none null undefined nil true false empty secreto clave contrasena contraseña mi_clave miclave clave_secreta clavesecreta secreto123
llave super_secreto supersecreto thisisasecret this_is_a_secret this-is-a-secret thisismysecret this_is_my_secret thisisasecretkey this-is-a-secret-key itsasecret itsasecrettoeverybody notasecret not-a-secret not_so_secret
notsosecret donttellanyone dont_tell_anyone somesecret some_secret some-secret somethingsecret something randomstring random_string random-string random random_secret longsecret very_secret very-secret-key ultrasecret
hackme insecure insecure-secret unsafe vulnerable ctf flag htb hackthebox
""".split() + ["keyboard cat", "secret key", "my secret", "my secret key", "super secret", "super secret key", "top secret", "your secret", "your secret key", "this is a secret", "this is my secret", "it's a secret", "change me", "change this",
               "some secret", "very secret", "secret cat", "keyboard-cat", "hello world", "_5#y2L\"F4Q8z\\n\\xec]/", "\\xec]/", "", "0" * 32, "a" * 32, "x" * 32,
               "404E635266556A586E3272357538782F413F4428472B4B6250645367566B5970", "9a4f2c8d3b7a1e6f45c8a0b3f267d8b1d4e6f3c8a9d2b5f8e3a9c8b5f6v8a3d9"]))
