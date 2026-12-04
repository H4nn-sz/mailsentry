package pe.mailsentry.mobile.datos.locales

import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.ContactsContract
import androidx.core.content.ContextCompat

/**
 * Gestor de verificación local de contactos.
 *
 * Principio de privacidad estricta:
 * 1. Solo consulta si un número específico existe en la libreta del teléfono.
 * 2. NUNCA lee la lista completa de contactos ni extrae nombres/direcciones.
 * 3. NUNCA sube, sincroniza ni almacena información de contactos fuera de la memoria RAM temporal.
 */
object ContactosHelper {

    fun esNumeroEnContactos(context: Context, numeroTelefonico: String): Boolean {
        if (numeroTelefonico.isBlank()) return false

        // Si el usuario no otorgó el permiso opcional, no podemos verificar localmente
        val tienePermiso = ContextCompat.checkSelfPermission(
            context,
            android.Manifest.permission.READ_CONTACTS
        ) == PackageManager.PERMISSION_GRANTED

        if (!tienePermiso) {
            return false
        }

        return try {
            val uri = Uri.withAppendedPath(
                ContactsContract.PhoneLookup.CONTENT_FILTER_URI,
                Uri.encode(numeroTelefonico)
            )
            val projection = arrayOf(ContactsContract.PhoneLookup._ID)

            context.contentResolver.query(uri, projection, null, null, null)?.use { cursor ->
                cursor.count > 0
            } ?: false
        } catch (_: Exception) {
            false
        }
    }
}
