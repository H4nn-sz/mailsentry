package pe.mailsentry.mobile.datos.locales

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "numeros_bloqueados")
data class NumeroBloqueado(
    @PrimaryKey
    val numeroNormalizado: String, // E164 ej. +2348031234567
    val motivo: String,
    val nivel: String, // alto, sospechoso, manual
    val fechaBloqueo: Long = System.currentTimeMillis()
)
