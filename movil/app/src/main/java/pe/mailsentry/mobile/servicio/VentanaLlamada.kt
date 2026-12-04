package pe.mailsentry.mobile.servicio

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.telephony.TelephonyManager
import android.text.TextUtils
import android.util.TypedValue
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.core.graphics.ColorUtils
import kotlinx.coroutines.launch
import pe.mailsentry.mobile.MailSentryApp
import pe.mailsentry.mobile.dominio.modelo.EvaluacionLlamada
import pe.mailsentry.mobile.dominio.modelo.FuenteEvaluacion
import pe.mailsentry.mobile.dominio.modelo.NivelRiesgo

/**
 * Identificador de llamadas sobre la pantalla de llamada entrante (como Truecaller): país, tipo de línea,
 * operador y riesgo, mientras suena. Necesita el permiso «Mostrar sobre otras apps». Se cierra al contestar,
 * al colgar, con la X o al minuto. Se puede arrastrar hacia arriba o abajo.
 */
object VentanaLlamada {

    private val principal = Handler(Looper.getMainLooper())
    private var vista: View? = null
    private var receptor: BroadcastReceiver? = null
    private val cerrarSolo = Runnable { ocultar() }

    fun puedeMostrarse(context: Context) = Settings.canDrawOverlays(context)

    fun mostrar(context: Context, e: EvaluacionLlamada, accion: String) {
        val app = context.applicationContext
        principal.post {
            ocultar()
            if (!puedeMostrarse(app)) return@post
            try {
                crear(app, e, accion)
            } catch (_: Exception) {
                // sin ventana queda la notificación: la llamada nunca se ve afectada
            }
        }
    }

    fun ocultar() {
        principal.removeCallbacks(cerrarSolo)
        val v = vista ?: return
        vista = null
        try {
            (v.context.getSystemService(Context.WINDOW_SERVICE) as WindowManager).removeView(v)
        } catch (_: Exception) { }
        receptor?.let { try { v.context.unregisterReceiver(it) } catch (_: Exception) { } }
        receptor = null
    }

    private fun Context.dp(valor: Int) = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, valor.toFloat(), resources.displayMetrics).toInt()

    private fun texto(ctx: Context, valor: String, tamano: Float, color: Int, negrita: Boolean = false, lineas: Int = 2) =
        TextView(ctx).apply {
            text = valor
            setTextSize(TypedValue.COMPLEX_UNIT_SP, tamano)
            setTextColor(color)
            if (negrita) typeface = Typeface.DEFAULT_BOLD
            maxLines = lineas
            ellipsize = TextUtils.TruncateAt.END
        }

    private fun pastilla(ctx: Context, valor: String, color: Int) = texto(ctx, valor, 12f, color, true, 1).apply {
        background = GradientDrawable().apply { cornerRadius = ctx.dp(99).toFloat(); setColor(color and 0x00FFFFFF or 0x33000000) }
        setPadding(ctx.dp(10), ctx.dp(3), ctx.dp(10), ctx.dp(3))
    }

    @SuppressLint("ClickableViewAccessibility")
    private fun crear(ctx: Context, e: EvaluacionLlamada, accion: String) {
        val wm = ctx.getSystemService(Context.WINDOW_SERVICE) as WindowManager
        val color = when (e.nivelRiesgo) {
            NivelRiesgo.PELIGROSO -> 0xFFEF4444.toInt()
            NivelRiesgo.SOSPECHOSO -> 0xFFF59E0B.toInt()
            NivelRiesgo.INFORMATIVO -> 0xFF60A5FA.toInt()
            NivelRiesgo.SEGURO -> 0xFF34D399.toInt()
        }
        val blanco = 0xFFF5F7FA.toInt()
        val gris = 0xFFA3ADBD.toInt()
        val info = e.infoTelefono

        val tarjeta = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(ctx.dp(18), ctx.dp(14), ctx.dp(14), ctx.dp(16))
            background = GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM,
                intArrayOf(ColorUtils.blendARGB(0xFF101419.toInt(), color, 0.30f), 0xFA101419.toInt())).apply {
                cornerRadius = ctx.dp(22).toFloat()
                setStroke(ctx.dp(2), color)
            }
            elevation = ctx.dp(12).toFloat()
        }

        // Cabecera: marca + cerrar
        val cabecera = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        cabecera.addView(texto(ctx, "🛡  MailSentry · Identificador", 12f, 0xFFFF8A4C.toInt(), true, 1),
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        cabecera.addView(texto(ctx, "✕", 18f, gris, true, 1).apply {
            setPadding(ctx.dp(12), ctx.dp(2), ctx.dp(6), ctx.dp(2))
            contentDescription = "Cerrar"
            setOnClickListener { ocultar() }
        })
        tarjeta.addView(cabecera)

        // Bandera grande + quién llama
        val cuerpo = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        val esEmpresa = e.fuente == FuenteEvaluacion.DIRECTORIO_EMPRESA && e.nivelRiesgo == NivelRiesgo.SEGURO
        val icono = when {
            esEmpresa -> "🏢"
            e.nivelRiesgo == NivelRiesgo.PELIGROSO -> "⚠️"
            else -> info?.banderaEmoji?.ifBlank { null } ?: "📞"
        }
        cuerpo.addView(texto(ctx, icono, 38f, blanco, lineas = 1).apply { setPadding(0, 0, ctx.dp(14), 0) })
        val columna = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val titulo = if (info != null && e.titular.startsWith(info.banderaEmoji) && info.banderaEmoji.isNotBlank())
            e.titular.removePrefix(info.banderaEmoji).trim() else e.titular
        columna.addView(texto(ctx, titulo, 20f, blanco, true))
        columna.addView(texto(ctx, info?.formatoInternacional?.ifBlank { null } ?: e.numero, 15f, blanco, lineas = 1))
        columna.addView(texto(ctx, e.subtitulo, 13f, gris, lineas = 3))
        cuerpo.addView(columna, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        tarjeta.addView(cuerpo, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
            topMargin = ctx.dp(10)
        })

        // Riesgo y qué hacer
        val fila = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        fila.addView(pastilla(ctx, when (e.nivelRiesgo) {
            NivelRiesgo.PELIGROSO -> "Peligro"
            NivelRiesgo.SOSPECHOSO -> "Sospechoso"
            NivelRiesgo.INFORMATIVO -> "Del extranjero"
            NivelRiesgo.SEGURO -> if (esEmpresa) "De su empresa" else "Sin reportes"
        }, color))
        when (accion) {
            "silenciada" -> "Silenciada"
            "rechazada" -> "Rechazada"
            else -> null
        }?.let { fila.addView(pastilla(ctx, it, gris),
            LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { leftMargin = ctx.dp(8) }) }
        tarjeta.addView(fila, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
            topMargin = ctx.dp(12)
        })
        if (e.nivelRiesgo != NivelRiesgo.SEGURO) {
            tarjeta.addView(texto(ctx, e.recomendacion, 13f, blanco, lineas = 3),
                LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { topMargin = ctx.dp(8) })
        }

        // Bloquear desde la misma ventana
        if (!esEmpresa && e.fuente != FuenteEvaluacion.LISTA_NEGRA_LOCAL) {
            tarjeta.addView(texto(ctx, "🚫  Bloquear este número", 14f, if (e.nivelRiesgo == NivelRiesgo.PELIGROSO) blanco else 0xFFFF8A4C.toInt(), true, 1).apply {
                gravity = Gravity.CENTER
                setPadding(0, ctx.dp(10), 0, ctx.dp(10))
                background = GradientDrawable().apply {
                    cornerRadius = ctx.dp(14).toFloat()
                    if (e.nivelRiesgo == NivelRiesgo.PELIGROSO) setColor(0xFFDC2626.toInt()) else setStroke(ctx.dp(1), 0xFFFF8A4C.toInt())
                }
                setOnClickListener {
                    val app = ctx as? MailSentryApp ?: (ctx.applicationContext as MailSentryApp)
                    val numero = info?.numeroE164?.ifBlank { null } ?: e.numero
                    app.alcanceApp.launch { app.repositorio.agregarAListaNegra(numero, "Bloqueado durante la llamada") }
                    Toast.makeText(ctx, "Bloqueado: las próximas llamadas de este número se rechazan.", Toast.LENGTH_LONG).show()
                    ocultar()
                }
            }, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { topMargin = ctx.dp(14) })
        }

        val alto = ctx.resources.displayMetrics.heightPixels
        val parametros = WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT,
        ).apply {
            gravity = Gravity.TOP
            y = (alto * 0.22).toInt()
            horizontalMargin = 0f
        }
        val contenedor = LinearLayout(ctx).apply {
            setPadding(ctx.dp(14), 0, ctx.dp(14), 0)
            addView(tarjeta, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        }

        // Arrastrar en vertical, para no tapar los botones del teléfono
        var inicioY = 0f
        var inicioPos = 0
        tarjeta.setOnTouchListener { _, ev ->
            when (ev.actionMasked) {
                MotionEvent.ACTION_DOWN -> { inicioY = ev.rawY; inicioPos = parametros.y; false }
                MotionEvent.ACTION_MOVE -> {
                    parametros.y = (inicioPos + (ev.rawY - inicioY).toInt()).coerceIn(0, alto - ctx.dp(200))
                    try { wm.updateViewLayout(contenedor, parametros) } catch (_: Exception) { }
                    true
                }
                else -> false
            }
        }

        wm.addView(contenedor, parametros)
        vista = contenedor
        tarjeta.alpha = 0f
        tarjeta.translationY = -ctx.dp(24).toFloat()
        tarjeta.animate().alpha(1f).translationY(0f).setDuration(220).start()

        // Al contestar o colgar se quita (necesita el permiso de Teléfono; si no, se cierra sola al minuto)
        val r = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) {
                val estado = i.getStringExtra(TelephonyManager.EXTRA_STATE)
                if (estado == TelephonyManager.EXTRA_STATE_IDLE || estado == TelephonyManager.EXTRA_STATE_OFFHOOK) ocultar()
            }
        }
        ContextCompat.registerReceiver(ctx, r, IntentFilter(TelephonyManager.ACTION_PHONE_STATE_CHANGED), ContextCompat.RECEIVER_EXPORTED)
        receptor = r
        principal.postDelayed(cerrarSolo, 60_000L)
    }
}
