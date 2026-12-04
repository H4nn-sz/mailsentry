package pe.mailsentry.mobile.datos.seguro

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Guarda la vinculación con el servidor (dirección y llave del celular).
 *
 * La llave se cifra con AES-256-GCM usando una clave que vive dentro del Android Keystore: nunca sale del
 * chip de seguridad del teléfono y no viaja en copias de seguridad. Si alguien copia los archivos de la app,
 * solo obtiene texto cifrado.
 */
class Boveda(context: Context) {

    private val prefs = context.getSharedPreferences("mailsentry_vinculo", Context.MODE_PRIVATE)

    data class Vinculo(val servidor: String, val token: String)

    fun leer(): Vinculo? {
        val servidor = prefs.getString(SERVIDOR, null) ?: return null
        val cifrado = prefs.getString(TOKEN, null) ?: return null
        return try {
            Vinculo(servidor, descifrar(cifrado))
        } catch (_: Exception) {
            null // la clave del Keystore se perdió (p. ej. restauración en otro equipo): hay que volver a vincular
        }
    }

    fun guardar(servidor: String, token: String) {
        prefs.edit().putString(SERVIDOR, servidor).putString(TOKEN, cifrar(token)).apply()
    }

    fun borrar() {
        prefs.edit().clear().apply()
    }

    private fun clave(): SecretKey {
        val almacen = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (almacen.getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val generador = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        generador.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return generador.generateKey()
    }

    private fun cifrar(texto: String): String {
        val cifra = Cipher.getInstance(TRANSFORMACION).apply { init(Cipher.ENCRYPT_MODE, clave()) }
        val datos = cifra.doFinal(texto.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(cifra.iv, Base64.NO_WRAP) + ":" + Base64.encodeToString(datos, Base64.NO_WRAP)
    }

    private fun descifrar(guardado: String): String {
        val (iv, datos) = guardado.split(":", limit = 2)
        val cifra = Cipher.getInstance(TRANSFORMACION)
        cifra.init(Cipher.DECRYPT_MODE, clave(), GCMParameterSpec(128, Base64.decode(iv, Base64.NO_WRAP)))
        return String(cifra.doFinal(Base64.decode(datos, Base64.NO_WRAP)), Charsets.UTF_8)
    }

    companion object {
        private const val KEYSTORE = "AndroidKeyStore"
        private const val ALIAS = "mailsentry_vinculo_v1"
        private const val TRANSFORMACION = "AES/GCM/NoPadding"
        private const val SERVIDOR = "servidor"
        private const val TOKEN = "token"
    }
}
