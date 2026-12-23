# MailSentry · Protección contra phishing y malware para empresas

[![Pruebas](https://github.com/H4nn-sz/mailsentry/actions/workflows/pruebas.yml/badge.svg)](https://github.com/H4nn-sz/mailsentry/actions/workflows/pruebas.yml)

**Página del producto:** https://h4nn-sz.github.io/mailsentry/

Programa en Python que vigila los correos de la empresa, detecta phishing con un motor de
5 capas más un modelo de IA que aprende de sus correcciones, revisa cada adjunto con un antivirus
(Microsoft Defender, MalwareBazaar y VirusTotal) y muestra todo en un panel web: cuántos ataques se
recibieron, de qué tipo, a quién atacaron, qué marcas imitaron y qué hacer. También revisa cualquier
archivo suelto (de WhatsApp, una USB o una descarga) antes de abrirlo.

Pensado para una MYPE peruana (bancos, SUNAT, Yape, couriers locales, fraude del CEO), con una
arquitectura que escala a una empresa grande (PostgreSQL, Microsoft 365, API, roles, auditoría).

---

## Inicio rápido (Windows)

1. Instale Python 3.11 o superior (marque *Add Python to PATH*).
2. Doble clic en **`Iniciar MailSentry.bat`**. La primera vez prepara todo solo (1–2 minutos).
3. Se abre el navegador: cree el usuario administrador.

### Probar con la demostración

```bash
python main.py demo
```

```bash
python main.py iniciar --demo
```

Crea una empresa ficticia (*Textiles del Sur S.A.C.*) con 90 días de correo: tráfico normal
mezclado con 14 tipos de ataque reales (BCP, Interbank, Yape, SUNAT, Microsoft 365, DocuSign,
fraude del CEO, cambio de cuenta de proveedor, facturas con malware, paquetes retenidos,
sextorsión...). El usuario y la contraseña se muestran en consola y quedan en
`data/demo-credenciales.txt`. La demo usa su propia base (`data/demo.db`), separada de sus datos reales.

## Conectar los buzones de la empresa

En **Buzones** (o en el paso 3 del asistente de bienvenida) escriba el correo: MailSentry reconoce el
proveedor por el dominio y, si es un dominio propio, por sus registros MX; muestra solo los pasos de ese
proveedor, con enlaces directos, y busca solo el servidor IMAP. No hay que editar archivos: la
contraseña queda en `.env` (solo en esta PC) y el buzón en `config.toml`.

| Correo de la empresa | Se reconoce por | Qué necesita |
|---|---|---|
| Gmail / Google Workspace | `gmail.com` o MX de Google | Contraseña de aplicación (requiere verificación en 2 pasos) |
| Yahoo, iCloud, Zoho | dominio o MX | Contraseña de aplicación |
| Hosting con cPanel | cualquier otro dominio | Contraseña del buzón; el servidor (`mail.` o `imap.` del dominio) se busca solo |
| Microsoft 365 / Exchange Online | MX de Microsoft | App registrada en Entra ID con permiso de aplicación `Mail.Read` (formulario en el panel) |
| Outlook.com / Hotmail personal | dominio | No disponible: Microsoft ya no permite leerlos con contraseña |

La contraseña solo se envía por TLS verificado y a servidores del proveedor o del propio dominio
(nunca a un filtro antispam de terceros que aparezca en el MX), y si el servidor responde que es
incorrecta no se prueba en otro. También funciona desde la terminal: `python main.py agregar-buzon`.

MailSentry lee los correos **sin marcarlos como leídos** y no modifica nada, salvo que configure
una carpeta `cuarentena` (entonces mueve ahí el phishing).

**Buzón de reportes:** cree `reportes@suempresa` con `tipo = "reportes"`. El personal reenvía ahí
los correos dudosos *como adjunto* y MailSentry analiza el correo original, no el reenvío.

### Asistente de bienvenida

En una instalación nueva, después de crear el administrador, MailSentry abre un asistente de 3 pasos:
nombre de la empresa, dominios y ciudad, directivos y conexión del correo. Todo queda guardado en la
base de datos, así que no hay que editar archivos para empezar.

### Primeros pasos recomendados

1. **Personal → marque a sus directivos** (gerente, jefe de finanzas) con nombre y apellido tal como
   firman. Así se detecta cuando alguien externo usa su nombre (fraude del CEO). MailSentry también
   aprende solo los nombres del personal a partir de los correos internos auténticos.
2. **Listas → dominios propios**: agregue todos los dominios de la empresa.
3. Revise las amenazas: **Confirmar phishing** / **Es legítimo**. Eso entrena la IA.

## Programa instalable para Windows (.exe)

Para usuarios sin Python: `MailSentry.exe` abre el panel, deja un ícono junto al reloj (abrir o salir) y crea un
acceso directo en el escritorio. Los datos de la empresa quedan en `%LOCALAPPDATA%\MailSentry`.

```bash
.venv\Scripts\python.exe -m pip install pyinstaller pystray
.venv\Scripts\python.exe herramientas/construir_exe.py     # resultado: dist/MailSentry/MailSentry.exe
ISCC herramientas\instalador.iss                           # con Inno Setup 6: dist/Instalar-MailSentry-<versión>.exe
```

Windows puede mostrar «SmartScreen» la primera vez porque el programa no está firmado digitalmente:
pulse *Más información → Ejecutar de todos modos*.

## Alertas automáticas con n8n

En **Buzones → Avisos automáticos** pegue la «Production URL» de un nodo *Webhook* de n8n y pulse *Enviar prueba*.
Cada phishing llega como JSON con `evento`, `nivel`, `puntaje`, `categoria_nombre`, `remitente_email`, `asunto`,
`correo_id`, etc. En `herramientas/n8n-alerta-phishing.json` hay un flujo listo para importar (Webhook → Gmail).
También sirve con Teams, Slack, Discord y Google Chat.

## Qué detecta

| Capa | Ejemplos |
|---|---|
| Autenticación | SPF, DKIM y DMARC fallidos; falsificación del dominio propio |
| Remitente | Dominios que imitan al suyo, a una marca o a un proveedor habitual (`textilesdeisur`, `micros0ft-office`, `viabcp-seguridad`, letras cirílicas); nombre de un directivo desde Gmail; "Responder a" desviado; cargo corporativo desde correo gratuito |
| Enlaces | Texto que muestra un dominio y lleva a otro; IPs; acortadores; hosting gratuito (`web.app`, `netlify.app`...); marca dentro de un dominio ajeno; listas públicas de phishing; desenvuelve Safe Links |
| Contenido | Urgencia, pedido de credenciales, cambio de cuenta bancaria, premios, extorsión, intimidación tributaria/judicial, códigos QR (quishing), formularios y scripts incrustados, falsas respuestas (`RE:` sin conversación) |
| Adjuntos | Ejecutables, doble extensión (`factura.pdf.exe`), macros, `.iso`, HTML/SVG de captura, PDF con JavaScript, ZIP cifrado con la clave en el mismo correo, programas, accesos directos y OneNote disfrazados (por sus primeros bytes, no por el nombre) |
| Antivirus | Cada adjunto pasa por Microsoft Defender y su huella por MalwareBazaar y VirusTotal |
| IA | Clasificador de texto (palabras + significado) con un modelo base listo desde el día 1, que se adapta con los correos que confirman sus analistas; reconoce variantes de ataques ya confirmados |
| Inteligencia (opcional) | VirusTotal (dominios, enlaces y adjuntos), URLhaus (enlaces que descargan malware) y feeds de phishing (`python main.py actualizar-feeds`) |

Cada correo recibe un puntaje 0–100, un veredicto (legítimo / sospechoso / phishing), un nivel de
riesgo, una categoría y la **explicación de cada señal**. Una señal crítica nunca puede ser
"suavizada" por la IA.

## Asistente de consultas (IA)

En **Asistente IA** (y dentro de cada correo) el personal pregunta en lenguaje simple: «¿por qué se
marcó así?», «¿puedo abrir el enlace?», «ya hice clic, ¿qué hago?», «¿qué ataques recibimos?».

- Responde al instante con el análisis de MailSentry, aunque no haya IA instalada.
- Si [Ollama](https://ollama.com/download) está en marcha en el mismo equipo, además una IA local
  redacta la respuesta y genera un resumen de cada correo dudoso. Con Ollama instalado, el botón
  **Instalar IA** (en *Asistente IA* o *Modelo de IA*) descarga el modelo recomendado
  (`qwen3:4b-instruct`, unos 2.5 GB) y muestra el avance. Hay dos modos, ambos con un límite de 15 s
  (`MAILSENTRY_IA_LIMITE`); si la IA no termina a tiempo se corta en la última frase completa:
  - **Rápido**: 2 a 4 frases directas, unos 8 s en una PC sin tarjeta gráfica.
  - **Profundo**: técnica del ataque, riesgo y 3 pasos concretos, unos 10 s.
  Con tarjeta gráfica se puede usar un modelo que razona (`MAILSENTRY_LLM_PROFUNDO=deepseek-r1:7b`).
  Las versiones «uncensored»/«abliterated» nunca se eligen solas porque ignoran las reglas de seguridad.
- Todo corre en el equipo de la empresa: el contenido de los correos no se envía a ningún servicio externo.
- El correo se le entrega a la IA como datos no confiables, y si un correo malicioso la convence de
  decir «es seguro», esa respuesta se descarta y se muestra la del análisis.

La IA semántica (que entiende el significado del texto) se descarga una sola vez, unos 220 MB:
sola al iniciar MailSentry, desde **Modelo de IA**, o con `python main.py descargar-ia`.

## Antivirus de adjuntos y archivos

| Motor | Qué hace | Costo | Qué sale del equipo |
|---|---|---|---|
| Microsoft Defender | Revisa el contenido del adjunto (copia temporal con extensión `.muestra`, que se borra al terminar) | Incluido en Windows 10/11 | Nada adicional |
| Análisis de MailSentry | Programas disfrazados por sus primeros bytes, macros, comprimidos cifrados, PDF/HTML con código | Incluido | Nada |
| MalwareBazaar y URLhaus (abuse.ch) | Huella del adjunto contra muestras de malware real; enlaces que descargan virus | Auth-Key gratis en [auth.abuse.ch](https://auth.abuse.ch/) | Solo la huella SHA-256 y el enlace sin parámetros |
| VirusTotal | Opinión de más de 70 antivirus | Ver abajo | Solo dominio, enlace sin parámetros y huella |

En el menú **Antivirus** cualquier usuario puede subir un archivo (hasta 32 MB) y ver el resultado de
cada motor antes de abrirlo. El archivo nunca se ejecuta ni se guarda. Defender detecta, por ejemplo, el
archivo de prueba estándar EICAR (`Virus:DOS/EICAR_Test_File`), comprobado en las pruebas automáticas.

**Licencias de los servicios externos.** Cada empresa usa sus propias claves (se conectan desde
**Buzones**), nunca una clave compartida del proveedor de MailSentry. Las condiciones de VirusTotal reservan
la API gratuita para uso no comercial: una empresa que lo use en su operación necesita su plan Premium.
abuse.ch es gratuito con uso razonable y puede pedir una suscripción (vía Spamhaus) para uso comercial
intensivo. Sin ninguno de los dos, los adjuntos igual se revisan con Defender y el análisis propio.

## App para celulares (Android)

[MailSentry Mobile](movil/) lleva el panel al celular y añade la protección que falta en las MYPEs:
WhatsApp, SMS y llamadas. Se descarga desde
[Releases](https://github.com/H4nn-sz/mailsentry/releases/latest) y requiere Android 10 o superior.

- **Vinculación:** en el panel, **Celulares → Generar código**, y se escanea el QR con la app. Cada
  celular recibe su propia llave, que se puede revocar; el servidor solo guarda su huella.
- **Con la empresa:** amenazas de los correos, antivirus de archivos (Defender, MalwareBazaar,
  VirusTotal), revisión completa de enlaces y el asistente con la IA local.
- **Sin conexión:** revisa enlaces, mensajes y QR (marcas imitadas, dominios engañosos), archivos y
  APK disfrazados, e identifica cada llamada desconocida al estilo Truecaller, con una ficha sobre la
  pantalla de llamada (bandera, país, ciudad, tipo de línea y operador). Silencia el Wangiri y guarda
  un historial de 30 días. Revisa cada SMS y mensaje de WhatsApp al llegar y avisa si trae una
  estafa, con reglas y una IA de texto que corre en el celular.
- **Directorio telefónico:** en **Celulares → Directorio telefónico** la empresa registra números
  confiables, que aparecen con su nombre, y estafas, que se rechazan en todos los celulares. Los
  empleados reportan estafas desde la app; con 2 reportes se bloquean para todos.

Se recomienda conectarla por HTTPS (proxy o Cloudflare Tunnel). En un Wi-Fi privado también funciona con
`host = "0.0.0.0"` en `config.toml`, pero sin HTTPS las contraseñas viajan sin cifrar por esa red. Detalles y compilación en [movil/README.md](movil/README.md).

## VirusTotal (opcional)

En **Buzones → VirusTotal** pegue la API key de su cuenta de
[virustotal.com](https://www.virustotal.com/gui/join-us) (la copia desde
[su página de API key](https://www.virustotal.com/gui/my-apikey)): MailSentry la prueba y la guarda cifrada
en este equipo. Se consulta únicamente para correos ya dudosos, respetando la cuota gratuita (4 consultas
por minuto, 500 al día; si se agota, el análisis sigue con las demás capas). Por privacidad se envía
solo el dominio, el enlace sin sus parámetros y la huella (hash) de los adjuntos.

## Rastreo del origen (globo del panel)

MailSentry toma la IP del servidor que **entregó** el correo al servidor de la empresa (cabeceras
`Received-SPF`, `Authentication-Results` o el primer `Received` con IP pública). Esa línea la escribe
su propio servidor, así que el atacante no puede falsificarla. Con esa IP obtiene el país y la región,
sin consultar servicios externos, usando la base gratuita de DB-IP:

```bash
python main.py actualizar-geoip
```

Descarga unos 5 MB (licencia CC BY 4.0) y se recomienda repetirlo una vez al mes. Luego ejecute
`python main.py reanalizar` para ubicar los correos ya guardados.

**Qué indica y qué no:**
- Indica el país del **servidor de envío**. Si el atacante usa una VPN o un servidor alquilado en otro
  país, se verá ese país.
- Si el correo llegó por **Gmail, Outlook, SendGrid u otro gran proveedor**, la IP es del proveedor y
  no dice nada del atacante. Esos correos se cuentan aparte ("vía Gmail…") y no se dibujan en el globo.
- Más precisión (ciudad, proveedor de internet o ASN, IP del cliente que algunos webmails declaran)
  es el siguiente paso planificado.

En la demostración, las ubicaciones son **ficticias**: se usan rangos de IP reservados para
documentación (RFC 5737), para no atribuir ataques a redes reales.

## Evaluación (resultados reales, con sus límites)

Se ejecutan con `python -m unittest discover -s tests -t .` (17 pruebas) y `python main.py simular`.

- **Simulación de empresa (90 días, 469 correos):** 132/132 ataques detectados y 0 legítimos
  marcados como phishing. **Advertencia:** los ataques simulados y las reglas los escribió el mismo
  autor, así que esta cifra prueba que todo el sistema funciona de punta a punta, no que detecte el
  100 % del phishing real.
- **Casos difíciles escritos aparte (19 correos .eml crudos):** 16 correctos; el directivo que escribe
  de verdad desde su Gmail queda como *sospechoso* (a verificar por teléfono, que es la política
  deseada) y **2 no se detectan**.
- **Límite conocido — cuentas de proveedores hackeadas:** si el correo real de un proveedor es
  robado y envía un enlace a SharePoint o a un dominio recién creado, todo es auténtico (remitente,
  firmas, plataforma) y un motor de reglas no lo ve. Mitigación: capacitación, verificación
  telefónica de pagos y, a futuro, antigüedad de dominios y análisis del sitio enlazado.
- **La IA en la demo marca F1 = 100 %:** es engañoso, porque los correos sintéticos se repiten
  por plantillas. Su valor real aparece con correos reales revisados por sus analistas.

## Comandos

```bash
python main.py iniciar               # panel + vigilancia de buzones
python main.py analizar correo.eml   # análisis en la terminal (o una carpeta completa)
python main.py vigilar --una-vez     # revisa los buzones sin abrir el panel
python main.py entrenar --reanalizar # entrena la IA y reanaliza todo
python main.py descargar-ia            # descarga la IA semántica (una vez, 220 MB)
python main.py crear-usuario ana --rol analista
python main.py actualizar-feeds      # descarga listas públicas de phishing
python main.py actualizar-geoip      # descarga la base de países por IP (rastreo del origen)
python main.py simular --dias 120    # mide la detección en una empresa ficticia
```

**API REST** (defina `MAILSENTRY_API_TOKEN` en `.env`): `POST /api/v1/analizar` (correo crudo),
`GET /api/v1/correos/<id>`, `GET /api/v1/estadisticas?periodo=30d`, con
`Authorization: Bearer <token>`.

## Material de venta

- **Página de venta** en [`sitio/`](sitio/index.html): web estática, sin dependencias y con el globo en vivo.
  Se puede publicar en GitHub Pages o en cualquier hosting. Antes de publicarla, busque `PERSONALIZAR` y
  complete su nombre, correo y WhatsApp.
- **Propuesta comercial** en [`ventas/`](ventas): copie `propuesta.example.toml` como `propuesta.toml`,
  complete sus datos y precios, y genere una propuesta por cliente:

```bash
python ventas/generar_propuesta.py "Comercial Ejemplo S.A.C." --contacto "Ana Torres" --buzones 12
```

  Se crea un HTML en `ventas/propuestas/`. Ábralo en Chrome y use Imprimir → Guardar como PDF.
  Los planes disponibles son `diagnostico`, `continua` y `empresa`.

## Seguridad del propio programa

- Usuarios con roles (lector, analista, administrador), contraseñas con hash y bitácora de auditoría.
- Fuerza bruta: bloqueo por IP (5 fallos) y por cuenta (10 fallos, aunque cambie la IP); el token de la
  API también se bloquea tras 20 intentos. No se puede averiguar qué usuarios existen por el tiempo de respuesta.
- El primer administrador solo se crea desde el propio equipo: nadie en la red puede adueñarse de una
  instalación recién abierta.
- Cambiar una contraseña cierra las sesiones abiertas de esa cuenta en otros equipos y desvincula sus celulares.
- Un correo malformado no detiene la vigilancia: se guarda como «sospechoso» y se sigue con el resto.
- Un remitente «permitido» solo recibe trato de confianza si el servidor de correo comprobó que es él.
- Los celulares tienen los mismos permisos que su usuario en el panel y un límite de consultas.
- Protección CSRF, cabeceras estrictas (CSP sin scripts en línea, sin marcos, sin caché de páginas con
  datos), redirecciones solo internas tras el login y exportación CSV sin inyección de fórmulas.
- Contraseñas de correo, API keys y la URL de la base se guardan **cifradas con DPAPI de Windows**
  (`dpapi:…` en `.env`): solo las puede descifrar la cuenta de Windows que las guardó, así que el archivo
  copiado a otra PC no sirve. Los `.env` antiguos en texto plano se cifran solos al arrancar. El archivo
  queda además con permisos solo para esa cuenta.
- Ninguna clave llega completa al navegador: el panel muestra solo sus 4 últimos caracteres. Los
  formularios de claves nunca devuelven lo que se escribió.
- Los secretos no aceptan saltos de línea (no se pueden inyectar variables) y los webhooks no
  pueden apuntar a la red interna ni redirigir hacia ella.
- Revisar archivos tiene límite de 20 por usuario cada 10 minutos, y conectar buzones, de 8 intentos.
- Con HTTPS, defina `MAILSENTRY_HTTPS=1`: cookie solo por HTTPS, HSTS y la IP real de cada visitante (el proxy
  debe estar en el mismo equipo; si está en otro, indique su IP en `MAILSENTRY_PROXY=192.168.1.5`).
- El HTML de los correos nunca se muestra: solo texto plano con los enlaces desactivados (`hxxps://`).
- Por defecto el panel solo es accesible desde la misma PC (`127.0.0.1`). Para abrirlo a la red use
  `host = "0.0.0.0"` **detrás de un proxy con HTTPS** (Caddy, IIS o Nginx).

## Varias empresas en un mismo equipo

Cada empresa puede tener su propia carpeta de datos (configuración, base, secretos) con
`MAILSENTRY_HOME`. Una carpeta nueva empieza vacía, con el asistente para crear el administrador:

```powershell
$env:MAILSENTRY_HOME = "D:\clientes\empresa-x"; .venv\Scripts\python.exe main.py iniciar
```

## Hoja de ruta hacia empresa mediana/grande

| Ya incluido | Siguiente paso |
|---|---|
| PostgreSQL con solo cambiar `url` | Docker y despliegue en servidor |
| Microsoft 365 vía Graph, IMAP | API de Gmail / Google Workspace |
| Roles, auditoría, API REST | Inicio de sesión con Entra ID / Google (SSO) |
| Buzón de reportes del personal | Botón "Reportar phishing" para Outlook |
| VirusTotal, feeds | Antigüedad de dominios (RDAP), lectura de códigos QR, análisis del sitio enlazado |
| Webhook a Teams/Slack | Envío a SIEM, multiempresa |

## Licencia

Código visible como portafolio; **todos los derechos reservados**. No se permite usarlo, copiarlo ni
ofrecerlo como servicio sin autorización escrita. Ver [LICENSE](LICENSE).

## Estructura

```
mailsentry/
  parser.py          lectura segura de .eml
  deteccion/         motor: autenticacion, remitente, enlaces, contenido, adjuntos, ml, inteligencia
  servicio.py        analiza + guarda + alerta (lo usan todas las entradas)
  ingesta/           IMAP, Microsoft Graph y vigilancia periódica
  origen.py          rastreo de la IP del servidor de envío
  geoip.py, paises.py  país y región por IP (base DB-IP local)
  estadisticas.py    datos del panel, reporte y recomendaciones
  web/               panel Flask; globo y gráficos sin dependencias externas (funciona sin internet)
herramientas/        generar_tierra.py: puntos del globo a partir de Natural Earth (dominio público)
  demo.py            empresa y ataques simulados
tests/               pruebas automáticas
```
