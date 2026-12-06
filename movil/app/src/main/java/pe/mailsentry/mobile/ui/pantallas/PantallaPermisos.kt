package pe.mailsentry.mobile.ui.pantallas

import androidx.compose.ui.graphics.Color
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Contacts
import androidx.compose.material.icons.filled.Forum
import androidx.compose.material.icons.filled.Layers
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material.icons.filled.PhoneInTalk
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Sms
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import pe.mailsentry.mobile.ui.Anillo
import pe.mailsentry.mobile.ui.FilaAccion
import pe.mailsentry.mobile.ui.Tarjeta
import pe.mailsentry.mobile.ui.tema.AcentoFondo
import pe.mailsentry.mobile.ui.tema.SuperficieOscura
import pe.mailsentry.mobile.ui.tema.BordeOscuro
import pe.mailsentry.mobile.ui.tema.FondoOscuro
import pe.mailsentry.mobile.ui.tema.ColorLlamadas
import pe.mailsentry.mobile.ui.tema.ColorMensajes
import pe.mailsentry.mobile.ui.tema.ColorQr
import pe.mailsentry.mobile.ui.tema.Acento
import pe.mailsentry.mobile.ui.tema.TextoPrincipal
import pe.mailsentry.mobile.ui.tema.TextoSecundario
import pe.mailsentry.mobile.ui.tema.VerdeSeguro

/** Lo que la app necesita de Android para proteger llamadas y mensajes. */
enum class Permiso(val titulo: String, val detalle: String, val icono: ImageVector, val esencial: Boolean) {
    LLAMADAS("Identificar llamadas", "Elegir MailSentry como app de identificador de llamadas y spam.", Icons.Default.Call, true),
    VENTANA("Mostrar sobre la llamada", "La ficha con país, línea y riesgo aparece encima mientras suena.", Icons.Default.Layers, true),
    TELEFONO("Estado del teléfono", "Para quitar la ficha al contestar o colgar.", Icons.Default.PhoneInTalk, false),
    CONTACTOS("Contactos", "No avisarle de quien ya conoce. Se consultan solo dentro del celular.", Icons.Default.Contacts, false),
    NOTIFICACIONES("Avisos", "Para alertarle de llamadas y mensajes peligrosos.", Icons.Default.Notifications, true),
    SMS("Revisar SMS al llegar", "Detecta enlaces falsos y estafas en sus SMS (smishing).", Icons.Default.Sms, true),
    MENSAJERIA("Revisar WhatsApp y Telegram", "Lee solo los avisos de apps de mensajería para detectar estafas.", Icons.Default.Forum, false),
    CAMARA("Cámara", "Para leer códigos QR y descubrir los falsos (quishing).", Icons.Default.QrCodeScanner, false),
}

private fun colorPermiso(p: Permiso) = when (p) {
    Permiso.LLAMADAS, Permiso.VENTANA, Permiso.TELEFONO, Permiso.CONTACTOS -> ColorLlamadas
    Permiso.SMS, Permiso.MENSAJERIA -> ColorMensajes
    Permiso.CAMARA -> ColorQr
    Permiso.NOTIFICACIONES -> Acento
}

@Composable
fun PantallaPermisos(
    concedidos: Set<Permiso>,
    primeraVez: Boolean,
    onActivarTodo: () -> Unit,
    onActivar: (Permiso) -> Unit,
    onAjustesApp: () -> Unit,
    onContinuar: () -> Unit,
) {
    val total = Permiso.entries.size
    val listos = concedidos.size
    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        // Cabecera
        Column(
            Modifier.fillMaxWidth().clip(RoundedCornerShape(24.dp))
                .background(Brush.linearGradient(listOf(Color(0xFF0A2417), Color(0xFF030A06)))).padding(22.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(if (primeraVez) "Bienvenido a MailSentry" else "Permisos de protección",
                        color = TextoPrincipal, fontSize = 25.sp, fontWeight = FontWeight.ExtraBold, lineHeight = 29.sp)
                    Text("Identificador de llamadas, antivirus y detector de estafas en SMS, WhatsApp y códigos QR.",
                        color = TextoPrincipal.copy(alpha = 0.85f), fontSize = 13.5.sp, lineHeight = 19.sp)
                }
                Spacer(Modifier.width(12.dp))
                Anillo(listos.toFloat() / total, TextoPrincipal, 64.dp, 6.dp) {
                    Text("$listos/$total", color = TextoPrincipal, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                }
            }
            if (listos < total) Button(onClick = onActivarTodo, modifier = Modifier.fillMaxWidth().height(50.dp),
                colors = ButtonDefaults.buttonColors(containerColor = AcentoFondo, contentColor = TextoPrincipal),
                shape = RoundedCornerShape(14.dp)) {
                Icon(Icons.Default.Shield, null)
                Spacer(Modifier.width(8.dp))
                Text("Activar toda la protección", fontWeight = FontWeight.Bold)
            }
            else Button(onClick = onContinuar, modifier = Modifier.fillMaxWidth().height(50.dp),
                colors = ButtonDefaults.buttonColors(containerColor = AcentoFondo, contentColor = TextoPrincipal),
                shape = RoundedCornerShape(14.dp)) {
                Icon(Icons.Default.CheckCircle, null)
                Spacer(Modifier.width(8.dp))
                Text(if (primeraVez) "Todo listo: empezar" else "Todo activo: volver", fontWeight = FontWeight.Bold)
            }
        }

        Tarjeta {
            Permiso.entries.forEach { p ->
                val ok = p in concedidos
                FilaAccion(p.icono, colorPermiso(p), p.titulo + if (p.esencial) "" else " (opcional)", p.detalle,
                    onClick = if (ok) null else ({ onActivar(p) })) {
                    if (ok) Icon(Icons.Default.CheckCircle, "Activado", tint = VerdeSeguro, modifier = Modifier.size(26.dp))
                    else OutlinedButton(onClick = { onActivar(p) }, shape = RoundedCornerShape(12.dp)) {
                        Text("Permitir", color = Acento, fontSize = 13.sp)
                    }
                }
            }
        }

        Tarjeta {
            Text("Su privacidad", color = TextoPrincipal, fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
            Text("Todo se revisa dentro del celular. MailSentry no sube sus contactos, llamadas ni mensajes, no tiene anuncios " +
                "y no le pide cuenta. Los mensajes normales no se guardan; solo queda registro de los peligrosos.",
                color = TextoSecundario, fontSize = 13.sp, lineHeight = 18.sp)
            Text("¿Android dice «Ajuste restringido»? Abra la información de la app, toque ⋮ arriba a la derecha y elija " +
                "«Permitir ajustes restringidos». Luego vuelva aquí.", color = TextoSecundario, fontSize = 12.5.sp, lineHeight = 17.sp)
            TextButton(onClick = onAjustesApp) { Text("Abrir la información de la app", color = Acento) }
        }

        Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
            TextButton(onClick = onContinuar) {
                Text(if (primeraVez) (if (listos == total) "Empezar" else "Seguir sin activar todo") else "Volver",
                    color = if (primeraVez && listos == total) Acento else TextoSecundario, fontSize = 15.sp)
            }
        }
    }
}
