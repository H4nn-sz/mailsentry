package pe.mailsentry.mobile.datos.locales

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface ListaNegraDao {

    @Query("SELECT * FROM numeros_bloqueados WHERE numeroNormalizado = :numero LIMIT 1")
    suspend fun buscarPorNumero(numero: String): NumeroBloqueado?

    @Query("SELECT * FROM numeros_bloqueados ORDER BY fechaBloqueo DESC")
    fun obtenerTodos(): Flow<List<NumeroBloqueado>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertar(bloqueado: NumeroBloqueado)

    @Query("DELETE FROM numeros_bloqueados WHERE numeroNormalizado = :numero")
    suspend fun eliminar(numero: String)
}
