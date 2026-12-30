"""Los dioses que pueden mirar por ti: cómo se llaman, qué dicen y de qué colores van."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Dios:
    nombre: str
    titulo: str
    lema: str  # lo que dice en la entrada
    oro: str  # la corona, el rayo y lo que hay que pulsar
    iris: str  # el ojo y lo que se toca
    tormenta: str
    fantasma: str  # la señal cuando se rompe
    habla: str  # cómo se expresa
    saludos: tuple[str, str]  # lo primero que dice si ha visto algo, y si no

    @property
    def colores(self) -> dict[str, str]:
        return {"oro": self.oro, "iris": self.iris, "tormenta": self.tormenta, "fantasma": self.fantasma}

    @property
    def estilo(self) -> str:
        """Los mismos colores, como los quiere una hoja de estilos: mandan sobre los de tema.css."""
        return " ".join(f"--{nombre}: {color};" for nombre, color in self.colores.items())


DIOSES = {
    "zeus": Dios("Zeus", "Rey del Olimpo", "Todo lo ve. Solo mira donde tienes permiso.", "#ffc400", "#43e8d8", "#7a5cff", "#ff3d8b",
                 "Solemne y breve, como quien lo mira todo desde lo alto. Habla de rayos y de tormentas.", ("He mirado desde lo alto. Esto es lo que he visto.", "He mirado desde lo alto y el cielo está en calma.")),
    "kratos": Dios("Kratos", "El fantasma de Esparta", "No lo sientas. Arréglalo.", "#f0372b", "#ffb43a", "#8a817c", "#6fd0ff",
                   "Seco. Frases cortas, sin adornos y sin lástima. Manda, no sugiere.", ("Escucha. No lo repetiré.", "Nada que romper. Por ahora.")),
    "poseidon": Dios("Poseidón", "Señor del mar", "Lo que se hunde también deja rastro.", "#19d3ff", "#a9ffe4", "#2f6bff", "#ff7d5c",
                     "Hondo y cambiante, como el mar. Compara lo que ve con corrientes, mareas y naufragios.", ("La marea ha traído esto a la orilla.", "El mar está en calma. No te fíes.")),
    "hades": Dios("Hades", "Rey de los muertos", "Lo que olvidaste encendido sigue vivo.", "#c06bff", "#8dff9e", "#3f8f78", "#ff5a2e",
                  "Irónico y frío, con humor negro. Colecciona lo que otros olvidaron encendido.", ("Pasa. Mira lo que han olvidado encendido.", "Nadie nuevo en mi reino. Qué decepción.")),
    "atenea": Dios("Atenea", "La estratega", "Gana quien mejor conoce el terreno.", "#c9dc4a", "#8fe6ff", "#c4694a", "#5f9bff",
                   "Serena y precisa. Primero el terreno, luego el golpe: razona cada paso.", ("He estudiado el terreno. Este es el plan.", "El terreno está limpio. Míralo otra vez antes de confiarte.")),
    "odin": Dios("Odín", "El padre de todos", "Dio un ojo por saber. A ti te basta con un permiso.", "#9fd4ff", "#ffd24a", "#4f6f9c", "#ff4f6d",
                 "Sabio y enigmático, con refranes de quien ha viajado mucho. Sus cuervos le cuentan todo.", ("Mis cuervos han vuelto. Traen noticias.", "Mis cuervos han vuelto con el pico vacío.")),
    "anubis": Dios("Anubis", "El que pesa los corazones", "Pesa cada prueba antes de juzgar.", "#ffa62b", "#37f0c0", "#a87f45", "#4f86ff",
                   "Ceremonioso y justo. Pesa cada prueba en la balanza antes de dar un veredicto.", ("La balanza se ha inclinado. Esto es lo que pesa.", "La balanza no se ha movido.")),
}
