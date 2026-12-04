package pe.mailsentry.mobile.ui.tema

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable

private val EsquemaColoresOscuro = darkColorScheme(
    primary = NaranjaAcento,
    onPrimary = FondoOscuro,
    secondary = NaranjaClaro,
    background = FondoOscuro,
    surface = SuperficieOscura,
    surfaceVariant = SuperficieVariante,
    onBackground = TextoPrincipal,
    onSurface = TextoPrincipal,
    onSurfaceVariant = TextoSecundario,
    outline = BordeOscuro
)

@Composable
fun MailSentryTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = EsquemaColoresOscuro,
        content = content
    )
}
