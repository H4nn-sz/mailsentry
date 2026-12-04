package pe.mailsentry.mobile.ui.pantallas

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.AttachFile
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.Shield
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import pe.mailsentry.mobile.ui.Pestana
import pe.mailsentry.mobile.ui.tema.SuperficieVariante
import pe.mailsentry.mobile.ui.tema.VerdeSeguro
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import pe.mailsentry.mobile.datos.remotos.Amenaza
import pe.mailsentry.mobile.datos.remotos.DetalleCorreo
import pe.mailsentry.mobile.datos.remotos.InfoServidor
import pe.mailsentry.mobile.ui.Insignia
import pe.mailsentry.mobile.ui.ListaSenales
import pe.mailsentry.mobile.ui.Tarjeta
import pe.mailsentry.mobile.ui.Titulo
import pe.mailsentry.mobile.ui.tema.BordeOscuro
import pe.mailsentry.mobile.ui.tema.NaranjaAcento
import pe.mailsentry.mobile.ui.tema.RojoPeligro
import pe.mailsentry.mobile.ui.tema.TextoPrincipal
import pe.mailsentry.mobile.ui.tema.TextoSecundario

private val NOMBRES_MOTOR = mapOf(
    "defender" to "Microsoft Defender", "malwarebazaar" to "MalwareBazaar",
    "virustotal" to "VirusTotal", "ia_local" to "IA local",
)

@Composable
fun PantallaInicio(
    vinculado: Boolean,
    info: InfoServidor?,
    amenazas: List<Amenaza>,
    cargando: Boolean,
    error: String?,
    onEscanearVinculo: () -> Unit,
    onRefrescar: () -> Unit,
    onAbrirCorreo: (Int) -> Unit,
    onDesvincular: () -> Unit,
    onIrA: (Pestana) -> Unit = {},
) {
    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        if (!vinculado) {
            TarjetaPersonal(onIrA)
            TarjetaVincular(onEscanearVinculo, cargando)
            return@Column
        }
        TarjetaEmpresa(info, cargando, error, onRefrescar)
        Tarjeta {
            Titulo("Amenazas de los últimos 30 días",
                if (amenazas.isEmpty()) "Sin correos sospechosos ni de phishing. Buen trabajo." else "${amenazas.size} correos para tener en cuenta")
            amenazas.forEachIndexed { i, a ->
                if (i > 0) HorizontalDivider(color = BordeOscuro)
                FilaAmenaza(a) { onAbrirCorreo(a.id) }
            }
        }
        TextButton(onClick = onDesvincular, modifier = Modifier.fillMaxWidth()) {
            Text("Desvincular este celular", color = TextoSecundario)
        }
    }
}

@Composable
private fun TarjetaPersonal(onIrA: (Pestana) -> Unit) {
    Tarjeta {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Titulo("Su protección personal",
                    "Todo se revisa dentro del celular: sin cuenta, sin anuncios y sin enviar sus datos a nadie.")
            }
            Icon(Icons.Default.Shield, null, tint = VerdeSeguro, modifier = Modifier.size(30.dp))
        }
        AccionPersonal(Icons.Default.Link, "Revisar un enlace o mensaje", "De WhatsApp, SMS o un código QR") { onIrA(Pestana.REVISAR) }
        AccionPersonal(Icons.Default.AttachFile, "Revisar un archivo", "APK y programas disfrazados de PDF o foto") { onIrA(Pestana.REVISAR) }
        AccionPersonal(Icons.Default.Call, "Proteger mis llamadas", "País de cada número y llamadas Wangiri") { onIrA(Pestana.LLAMADAS) }
        Text("También puede compartir un mensaje o archivo con MailSentry desde WhatsApp, SMS o Gmail.",
            color = TextoSecundario, fontSize = 12.5.sp, lineHeight = 17.sp)
    }
}

@Composable
private fun AccionPersonal(icono: ImageVector, titulo: String, detalle: String, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(SuperficieVariante).clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(icono, null, tint = NaranjaAcento, modifier = Modifier.size(22.dp))
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(titulo, color = TextoPrincipal, fontSize = 14.5.sp, fontWeight = FontWeight.Medium)
            Text(detalle, color = TextoSecundario, fontSize = 12.sp)
        }
        Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, null, tint = TextoSecundario)
    }
}

@Composable
private fun TarjetaVincular(onEscanear: () -> Unit, cargando: Boolean) {
    Tarjeta {
        Titulo("¿Su empresa usa MailSentry?",
            "Vincule el celular para ver las amenazas de los correos de la empresa, revisar archivos con antivirus y usar el asistente.")
        Text("En el panel de MailSentry abra Celulares → Generar código y escanéelo.",
            color = TextoSecundario, fontSize = 13.sp, lineHeight = 19.sp)
        OutlinedButton(onClick = onEscanear, enabled = !cargando, modifier = Modifier.fillMaxWidth()) {
            if (cargando) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
            else {
                Icon(Icons.Default.QrCodeScanner, contentDescription = null, tint = NaranjaAcento)
                Spacer(Modifier.width(8.dp))
                Text("Vincular con mi empresa", color = NaranjaAcento)
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun TarjetaEmpresa(info: InfoServidor?, cargando: Boolean, error: String?, onRefrescar: () -> Unit) {
    Tarjeta {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(info?.empresa ?: "Conectando…", color = TextoPrincipal, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                Text(
                    if (info == null) "Servidor MailSentry" else
                        "${info.buzones} ${if (info.buzones == 1) "buzón vigilado" else "buzones vigilados"} · ${info.dispositivo}",
                    color = TextoSecundario, fontSize = 13.sp,
                )
            }
            if (cargando) CircularProgressIndicator(Modifier.size(22.dp), strokeWidth = 2.dp)
            else IconButton(onClick = onRefrescar) { Icon(Icons.Default.Refresh, "Actualizar", tint = TextoSecundario) }
        }
        if (error != null) Text(error, color = RojoPeligro, fontSize = 13.sp)
        info?.motores?.let { motores ->
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                motores.forEach { (clave, activo) ->
                    Insignia(if (activo) "legitimo" else "sospechoso", NOMBRES_MOTOR[clave] ?: clave)
                }
            }
        }
    }
}

@Composable
private fun FilaAmenaza(a: Amenaza, onClick: () -> Unit) {
    Column(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(3.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Insignia(a.veredicto)
            Spacer(Modifier.width(8.dp))
            Text(a.fecha, color = TextoSecundario, fontSize = 11.5.sp)
        }
        Text(a.asunto, color = TextoPrincipal, fontSize = 14.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
        Text(listOfNotNull(a.remitente, a.marca?.let { "imita a $it" }, a.categoria.takeIf { it.isNotBlank() })
            .joinToString(" · "), color = TextoSecundario, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
fun DialogoCorreo(detalle: DetalleCorreo, onCerrar: () -> Unit, onPreguntar: () -> Unit) {
    AlertDialog(
        onDismissRequest = onCerrar,
        title = { Text(detalle.amenaza.asunto, fontSize = 16.sp) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Insignia(detalle.amenaza.veredicto, "${detalle.amenaza.veredicto.replaceFirstChar { it.uppercase() }} · ${detalle.amenaza.puntaje}/100")
                Text("De: ${detalle.amenaza.remitente}", fontSize = 13.sp, color = TextoSecundario)
                if (detalle.destinatario.isNotBlank()) Text("Para: ${detalle.destinatario}", fontSize = 13.sp, color = TextoSecundario)
                ListaSenales(detalle.senales)
            }
        },
        confirmButton = { OutlinedButton(onClick = onPreguntar) { Text("¿Qué hago?") } },
        dismissButton = { TextButton(onClick = onCerrar) { Text("Cerrar") } },
    )
}
