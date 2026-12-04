package pe.mailsentry.mobile.datos.locales

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(entities = [NumeroBloqueado::class], version = 1, exportSchema = false)
abstract class SentryDatabase : RoomDatabase() {

    abstract fun listaNegraDao(): ListaNegraDao

    companion object {
        @Volatile
        private var INSTANCIA: SentryDatabase? = null

        fun obtenerInstancia(context: Context): SentryDatabase {
            return INSTANCIA ?: synchronized(this) {
                val instancia = Room.databaseBuilder(
                    context.applicationContext,
                    SentryDatabase::class.java,
                    "mailsentry_local.db"
                ).fallbackToDestructiveMigration().build()
                INSTANCIA = instancia
                instancia
            }
        }
    }
}
