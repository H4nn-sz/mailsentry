package pe.mailsentry.mobile.ui.pantallas

import pe.mailsentry.mobile.R
import androidx.compose.ui.res.vectorResource
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.AutoAwesome
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.Business
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.Forum
import androidx.compose.material.icons.filled.GppGood
import androidx.compose.material.icons.filled.GppMaybe
import androidx.compose.material.icons.filled.Link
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import pe.mailsentry.mobile.datos.remotos.Amenaza
import pe.mailsentry.mobile.datos.remotos.DetalleCorreo
import pe.mailsentry.mobile.datos.remotos.InfoServidor
import pe.mailsentry.mobile.ui.Anillo
import pe.mailsentry.mobile.ui.FilaAccion
import pe.mailsentry.mobile.ui.IconoColor
import pe.mailsentry.mobile.ui.Insignia
import pe.mailsentry.mobile.ui.ListaSenales
import pe.mailsentry.mobile.ui.Pestana
import pe.mailsentry.mobile.ui.Seccion
import pe.mailsentry.mobile.ui.Tarjeta
import pe.mailsentry.mobile.ui.Titulo
import pe.mailsentry.mobile.ui.tema.AcentoFondo
import pe.mailsentry.mobile.ui.tema.FondoOscuro
import pe.mailsentry.mobile.ui.tema.BordeOscuro
import pe.mailsentry.mobile.ui.tema.ColorArchivos
import pe.mailsentry.mobile.ui.tema.ColorEnlaces
import pe.mailsentry.mobile.ui.tema.ColorIa
import pe.mailsentry.mobile.ui.tema.ColorLlamadas
import pe.mailsentry.mobile.ui.tema.ColorMensajes
import pe.mailsentry.mobile.ui.tema.ColorQr
import pe.mailsentry.mobile.ui.tema.Acento
import pe.mailsentry.mobile.ui.tema.RojoPeligro
import pe.mailsentry.mobile.ui.tema.SuperficieOscura
import pe.mailsentry.mobile.ui.tema.TextoPrincipal
import pe.mailsentry.mobile.ui.tema.TextoSecundario
import pe.mailsentry.mobile.ui.tema.VerdeSeguro

private val NOMBRES_MOTOR = mapOf(
    "defender" to "Microsoft Defender", "malwarebazaar" to "MalwareBazaar",
    "virustotal" to "VirusTotal", "ia_local" to "IA local",
)

/** Números de la protección de este celular (últimos 30 días). */
data class Resumen(val llamadas: Int = 0, val detenidas: Int = 0, val mensajes: Int = 0, val estafas: Int = 0)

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
    concedidos: Set<Permiso> = Permiso.entries.toSet(),
    resumen: Resumen = Resumen(),
    onPermisos: () -> Unit = {},
    onEscanearQr: () -> Unit = {},
    onElegirArchivo: () -> Unit = {},
) {
    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        EstadoProteccion(concedidos, onPermisos)
        Estadisticas(resumen)

        Seccion("Revisar ahora")
        AccesosRapidos(onIrA, onEscanearQr, onElegirArchivo)

        Seccion("Protección automática")
        Tarjeta {
            val llamadas = Permiso.LLAMADAS in concedidos
            val mensajes = Permiso.SMS in concedidos || Permiso.MENSAJERIA in concedidos
            FilaAccion(Icons.Default.Call, ColorLlamadas, "Identificador de llamadas",
                "País, operador y riesgo de cada número. Silencia el Wangiri.", { onIrA(Pestana.LLAMADAS) }) { Estado(llamadas) }
            HorizontalDivider(color = BordeOscuro.copy(alpha = 0.6f))
            FilaAccion(Icons.Default.Forum, ColorMensajes, "SMS y WhatsApp",
                "Avisa al instante si llega un enlace falso o una estafa.", if (mensajes) ({ onIrA(Pestana.REVISAR) }) else onPermisos) { Estado(mensajes) }
            HorizontalDivider(color = BordeOscuro.copy(alpha = 0.6f))
            FilaAccion(ImageVector.vectorResource(R.drawable.ic_ojo), ColorIa, "IA antiestafas",
                "Reconoce mensajes de fraude sin internet. Pregúntele qué hacer.", { onIrA(Pestana.ASISTENTE) }) {
                Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, null, tint = TextoSecundario)
            }
        }

        if (!vinculado) {
            Seccion("Para empresas")
            TarjetaVincular(onEscanearVinculo, cargando)
            return@Column
        }
        Seccion("Su empresa")
        TarjetaEmpresa(info, cargando, error, onRefrescar)
        Tarjeta {
            Titulo("Correos peligrosos · 30 días",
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
private fun Estado(activo: Boolean) {
    Text(if (activo) "Activo" else "Activar", color = if (activo) VerdeSeguro else Acento, fontSize = 13.5.sp,
        fontWeight = FontWeight.ExtraBold,
        modifier = Modifier.clip(RoundedCornerShape(99.dp))
            .background((if (activo) VerdeSeguro else Acento).copy(alpha = 0.15f)).padding(horizontal = 10.dp, vertical = 4.dp))
}

@Composable
private fun EstadoProteccion(concedidos: Set<Permiso>, onPermisos: () -> Unit) {
    val esenciales = Permiso.entries.filter { it.esencial }
    val faltan = esenciales.count { it !in concedidos }
    val completo = faltan == 0
    val fondo = if (completo) listOf(Color(0xFF0A2417), Color(0xFF030A06)) else listOf(Color(0xFF2B0C0C), Color(0xFF0B0303))
    Column(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(24.dp)).background(Brush.linearGradient(fondo)).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Anillo(concedidos.size.toFloat() / Permiso.entries.size, if (completo) VerdeSeguro else TextoPrincipal, 88.dp, 10.dp) {
                Icon(if (completo) Icons.Default.GppGood else Icons.Default.GppMaybe, null, tint = TextoPrincipal, modifier = Modifier.size(40.dp))
            }
            Spacer(Modifier.width(18.dp))
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(if (completo) "Está protegido" else "Protección incompleta", color = TextoPrincipal, fontSize = 26.sp,
                    fontWeight = FontWeight.ExtraBold, lineHeight = 30.sp)
                Text(if (completo) "Llamadas, mensajes, enlaces y archivos bajo vigilancia."
                    else "Falta${if (faltan == 1) "" else "n"} $faltan permiso${if (faltan == 1) "" else "s"} para protegerle en llamadas y mensajes.",
                    color = TextoPrincipal.copy(alpha = 0.9f), fontSize = 14.5.sp, lineHeight = 20.sp, fontWeight = FontWeight.Medium)
            }
        }
        if (!completo) Button(onClick = onPermisos, modifier = Modifier.fillMaxWidth().height(48.dp), shape = RoundedCornerShape(14.dp),
            colors = ButtonDefaults.buttonColors(containerColor = AcentoFondo, contentColor = TextoPrincipal)) {
            Text("Completar la protección", fontWeight = FontWeight.Bold)
        }
    }
}

@Composable
private fun Estadisticas(r: Resumen) {
    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Cifra(Modifier.weight(1f), "${r.llamadas}", "llamadas\nidentificadas", ColorLlamadas)
        Cifra(Modifier.weight(1f), "${r.detenidas + r.estafas}", "estafas\ndetenidas", RojoPeligro)
        Cifra(Modifier.weight(1f), "${r.mensajes}", "mensajes\nrevisados", ColorMensajes)
    }
}

@Composable
private fun Cifra(modifier: Modifier, valor: String, etiqueta: String, color: Color) {
    Column(
        modifier.clip(RoundedCornerShape(18.dp)).background(Brush.verticalGradient(listOf(color.copy(alpha = 0.16f), SuperficieOscura)))
            .border(1.5.dp, color.copy(alpha = 0.3f), RoundedCornerShape(18.dp)).padding(horizontal = 14.dp, vertical = 14.dp),
    ) {
        Text(valor, color = color, fontSize = 32.sp, fontWeight = FontWeight.ExtraBold, lineHeight = 36.sp)
        Text(etiqueta, color = TextoPrincipal.copy(alpha = 0.85f), fontSize = 12.5.sp, lineHeight = 15.sp, fontWeight = FontWeight.SemiBold)
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AccesosRapidos(onIrA: (Pestana) -> Unit, onEscanearQr: () -> Unit, onElegirArchivo: () -> Unit) {
    val accesos = listOf(
        Acceso(Icons.Default.Link, ColorEnlaces, "Enlace", "¿Es phishing?") { onIrA(Pestana.REVISAR) },
        Acceso(Icons.Default.Forum, ColorQr, "Mensaje", "SMS o WhatsApp") { onIrA(Pestana.REVISAR) },
        Acceso(Icons.Default.QrCodeScanner, ColorQr, "Código QR", "Antes de pagar", onEscanearQr),
        Acceso(Icons.Default.BugReport, ColorEnlaces, "Antivirus", "Archivos y APK", onElegirArchivo),
    )
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        accesos.chunked(2).forEach { fila ->
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                fila.forEach { a -> MosaicoAcceso(a, Modifier.weight(1f)) }
            }
        }
    }
}

private class Acceso(val icono: ImageVector, val color: Color, val titulo: String, val detalle: String, val onClick: () -> Unit)

@Composable
private fun MosaicoAcceso(a: Acceso, modifier: Modifier) {
    Column(
        modifier.clip(RoundedCornerShape(20.dp))
            .background(Brush.verticalGradient(listOf(a.color.copy(alpha = 0.22f), a.color.copy(alpha = 0.04f))))
            .border(1.5.dp, a.color.copy(alpha = 0.35f), RoundedCornerShape(20.dp))
            .clickable(onClick = a.onClick).padding(18.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        IconoColor(a.icono, a.color, 54.dp)
        Column {
            Text(a.titulo, color = TextoPrincipal, fontSize = 19.sp, fontWeight = FontWeight.ExtraBold)
            Text(a.detalle, color = TextoPrincipal.copy(alpha = 0.75f), fontSize = 13.5.sp, fontWeight = FontWeight.Medium)
        }
    }
}

@Composable
private fun TarjetaVincular(onEscanear: () -> Unit, cargando: Boolean) {
    Tarjeta {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconoColor(Icons.Default.Business, Acento, 44.dp)
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Titulo("¿Su empresa usa MailSentry?", "Vea las amenazas de los correos, el directorio telefónico del equipo y use el antivirus y la IA del servidor.")
            }
        }
        OutlinedButton(onClick = onEscanear, enabled = !cargando, modifier = Modifier.fillMaxWidth().height(46.dp), shape = RoundedCornerShape(14.dp)) {
            if (cargando) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
            else {
                Icon(Icons.Default.QrCodeScanner, contentDescription = null, tint = Acento)
                Spacer(Modifier.width(8.dp))
                Text("Vincular con el código del panel", color = Acento)
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun TarjetaEmpresa(info: InfoServidor?, cargando: Boolean, error: String?, onRefrescar: () -> Unit) {
    Tarjeta {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconoColor(Icons.Default.Business, Acento, 44.dp)
            Spacer(Modifier.width(14.dp))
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
        containerColor = SuperficieOscura,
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
