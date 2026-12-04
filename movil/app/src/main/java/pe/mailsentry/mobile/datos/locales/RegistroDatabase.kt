package pe.mailsentry.mobile.datos.locales

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.Transaction
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import kotlinx.coroutines.flow.Flow

/** Una llamada entrante identificada por MailSentry (solo números que no están en la agenda). */
@Entity(tableName = "llamadas")
data class LlamadaRegistrada(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val numero: String,
    val numeroE164: String,
    val bandera: String,
    val pais: String,
    val operador: String,
    val tipoLinea: String,
    val nivel: String,      // NivelRiesgo
    val titular: String,
    val detalle: String,
    val accion: String,     // permitida | silenciada | rechazada
    val fecha: Long = System.currentTimeMillis(),
)

/** Copia local del directorio telefónico de la empresa: identifica llamadas aunque no haya conexión. */
@Entity(tableName = "numeros_empresa")
data class NumeroEmpresaLocal(
    @PrimaryKey val numeroE164: String,
    val tipo: String,       // confiable | estafa
    val nombre: String,
    val reportes: Int,
    val bloquear: Boolean,
)

/** Mensaje (SMS, WhatsApp, Telegram…) que MailSentry revisó al llegar y en el que encontró riesgo. */
@Entity(tableName = "mensajes")
data class MensajeRevisado(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val aplicacion: String, // SMS, WhatsApp, Telegram…
    val remitente: String,
    val extracto: String,   // primeros caracteres, para reconocerlo
    val enlace: String,
    val veredicto: String,  // phishing | sospechoso
    val puntaje: Int,
    val motivo: String,     // la señal principal
    val fecha: Long = System.currentTimeMillis(),
)

@Dao
interface RegistroDao {
    @Insert
    suspend fun guardarMensaje(mensaje: MensajeRevisado): Long

    @Query("SELECT * FROM mensajes ORDER BY fecha DESC LIMIT 50")
    fun mensajes(): Flow<List<MensajeRevisado>>

    @Query("DELETE FROM mensajes WHERE fecha < :antes")
    suspend fun limpiarMensajesAntiguos(antes: Long)

    @Query("DELETE FROM mensajes")
    suspend fun borrarMensajes()

    @Insert
    suspend fun registrar(llamada: LlamadaRegistrada): Long

    @Query("SELECT * FROM llamadas ORDER BY fecha DESC LIMIT 100")
    fun historial(): Flow<List<LlamadaRegistrada>>

    /** El historial se guarda 30 días como mucho. */
    @Query("DELETE FROM llamadas WHERE fecha < :antes")
    suspend fun limpiarAntiguas(antes: Long)

    @Query("DELETE FROM llamadas")
    suspend fun borrarHistorial()

    @Query("SELECT * FROM numeros_empresa WHERE numeroE164 = :numero LIMIT 1")
    suspend fun numeroEmpresa(numero: String): NumeroEmpresaLocal?

    @Query("SELECT COUNT(*) FROM numeros_empresa")
    fun totalDirectorio(): Flow<Int>

    @Query("DELETE FROM numeros_empresa")
    suspend fun vaciarDirectorio()

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun guardarDirectorio(numeros: List<NumeroEmpresaLocal>)

    @Transaction
    suspend fun reemplazarDirectorio(numeros: List<NumeroEmpresaLocal>) {
        vaciarDirectorio()
        guardarDirectorio(numeros)
    }
}

/**
 * Base aparte de la lista de bloqueo (SentryDatabase): así agregar el historial no obliga a migrar
 * ni arriesga los números que el usuario ya bloqueó.
 */
@Database(entities = [LlamadaRegistrada::class, NumeroEmpresaLocal::class, MensajeRevisado::class], version = 2, exportSchema = false)
abstract class RegistroDatabase : RoomDatabase() {
    abstract fun registroDao(): RegistroDao

    companion object {
        @Volatile private var instancia: RegistroDatabase? = null

        /** 1.4.0: tabla de mensajes revisados; el historial de llamadas se conserva. */
        private val MIGRACION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("CREATE TABLE IF NOT EXISTS `mensajes` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, " +
                    "`aplicacion` TEXT NOT NULL, `remitente` TEXT NOT NULL, `extracto` TEXT NOT NULL, `enlace` TEXT NOT NULL, " +
                    "`veredicto` TEXT NOT NULL, `puntaje` INTEGER NOT NULL, `motivo` TEXT NOT NULL, `fecha` INTEGER NOT NULL)")
            }
        }

        fun obtener(context: Context): RegistroDatabase = instancia ?: synchronized(this) {
            instancia ?: Room.databaseBuilder(context.applicationContext, RegistroDatabase::class.java, "mailsentry_registro.db")
                .addMigrations(MIGRACION_1_2)
                .build().also { instancia = it }
        }
    }
}
