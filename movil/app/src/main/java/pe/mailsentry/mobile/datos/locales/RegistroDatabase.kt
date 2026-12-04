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

@Dao
interface RegistroDao {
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
@Database(entities = [LlamadaRegistrada::class, NumeroEmpresaLocal::class], version = 1, exportSchema = false)
abstract class RegistroDatabase : RoomDatabase() {
    abstract fun registroDao(): RegistroDao

    companion object {
        @Volatile private var instancia: RegistroDatabase? = null

        fun obtener(context: Context): RegistroDatabase = instancia ?: synchronized(this) {
            instancia ?: Room.databaseBuilder(context.applicationContext, RegistroDatabase::class.java, "mailsentry_registro.db")
                .build().also { instancia = it }
        }
    }
}
