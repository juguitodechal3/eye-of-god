"""Lo justo de cada protocolo para hacerle a un servicio una pregunta inofensiva y entender lo que contesta.

Aquí solo se componen y se leen mensajes: enviarlos, siempre dentro del alcance, es cosa de `red`.
Leer algo cortado o inventado da ValueError.
"""

MAXIMO = 16_000_000


def recibir(conexion, n: int) -> bytes:
    """Justo `n` octetos de una conexión."""
    if n > MAXIMO:
        raise ValueError("mensaje enorme")
    datos = bytearray()
    while len(datos) < n:
        if not (trozo := conexion.recv(min(n - len(datos), 65_536))):
            raise ValueError("cortó a medias")
        datos += trozo
    return bytes(datos)


def recibir_marco(conexion) -> bytes:
    """Un mensaje precedido de su largo en cuatro octetos, como los de SMB, Kerberos y NFS."""
    return recibir(conexion, int.from_bytes(recibir(conexion, 4), "big") & 0xFFFFFF)
