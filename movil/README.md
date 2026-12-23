# MailSentry Mobile

La app de Android de MailSentry. Hace lo mismo que el panel web, pero en el celular. Además protege
lo que llega por WhatsApp, SMS y llamadas: ahí es donde más se estafa a las MYPEs.

**Descarga:** [última versión (APK)](https://github.com/H4nn-sz/mailsentry/releases/latest). Requiere Android 10 o superior.

**Dos usos:**

- **Personal (gratis):** funciona sola, sin cuenta, sin anuncios y sin conectarse a ningún servidor. Todo se revisa dentro del teléfono.
- **Con una empresa:** se vincula al servidor MailSentry de la empresa con un QR y suma las amenazas del correo, el antivirus completo y el asistente.

## Qué hace

| Pestaña | Sin vincular (funciona sin internet) | Vinculada al servidor de la empresa |
|---|---|---|
| **Inicio** | Estado de la protección (permisos activos), cifras de llamadas y mensajes revisados, accesos a enlace, mensaje, QR y antivirus | Además: amenazas de los últimos 30 días en los correos de la empresa, motores activos, detalle de cada correo |
| **Revisar** | **Antiphishing, antismishing y antiquishing:** enlaces, mensajes completos de SMS o WhatsApp y códigos QR (también Wi-Fi abiertas y QR que llaman a un número). Marcas imitadas (40 peruanas y globales), punycode, IP, acortadores, hosting gratuito, frases de estafa («le yapeé por error», «pásame el código», paquete retenido…) y la IA del celular. **Antivirus:** tipo real del archivo por sus bytes, APK, doble extensión, macros. Lista de mensajes peligrosos detectados al llegar | Además: análisis completo del servidor (listas de phishing, URLhaus, VirusTotal) y antivirus con Microsoft Defender, MalwareBazaar y VirusTotal |
| **Llamadas** | Identificador al estilo Truecaller: mientras suena, **una ficha sobre la pantalla de llamada** muestra bandera, país, ciudad (fijos), tipo de línea, operador y nivel de riesgo, con un botón para bloquear. Se quita al contestar o colgar. Silencia el Wangiri (+247, +881…) o lo rechaza si se activa. Historial de 30 días y lista de bloqueo | Además: **directorio de la empresa** (los números confiables aparecen con su nombre, p. ej. «🏢 Banco · ejecutivo»), **estafas reportadas por el equipo** (con 2 reportes se rechazan en todos los celulares) y reputación del servidor |
| **IA** | Asistente sin internet: pegue un mensaje y le dice si es estafa; pregunte qué hacer si ya cayó (código compartido, Yape «por error», APK instalada…) | Las preguntas van a la IA privada del servidor de la empresa; nada va a servicios externos |

**Protección automática:** cada SMS que llega se revisa al instante, y también los mensajes de WhatsApp,
Telegram y Messenger (leyendo sus notificaciones). Si trae una estafa, avisa con una notificación.

**La IA del celular** es un clasificador de texto (Bayes ingenuo) que aprende al abrir la app de ejemplos
de mensajes de estafa y normales en español del Perú. Da el porcentaje de parecido con una estafa y se
suma a las reglas. Funciona sin internet.

También aparece en **Compartir** desde WhatsApp, SMS o Gmail: se comparte un mensaje o un archivo y la app lo revisa.

## Permisos

La primera vez, la app muestra una bienvenida con **Activar toda la protección**, que pide uno tras otro:

| Permiso | Para qué |
|---|---|
| App de identificador de llamadas y spam | Identificar, silenciar y rechazar llamadas |
| Mostrar sobre otras apps | La ficha encima de la llamada entrante |
| Teléfono | Quitar la ficha al contestar o colgar |
| Contactos | No avisar de números conocidos |
| Notificaciones | Avisos de llamadas y mensajes peligrosos |
| Recibir SMS | Revisar cada SMS al llegar |
| Acceso a notificaciones | Revisar los mensajes de WhatsApp, Telegram y Messenger |
| Cámara | Leer códigos QR |

Si Android muestra **«Ajuste restringido»** (pasa con APK instaladas fuera de Play Store), abra la
información de la app, toque ⋮ y elija **Permitir ajustes restringidos**.

## Cómo se vincula

1. En el panel de MailSentry abra **Celulares** y pulse **Generar código**.
2. En la app pulse **Vincular con mi empresa** y escanee el QR.
3. Compruebe la dirección del servidor que muestra la app y confirme. Sin esa confirmación no se conecta ni
   guarda nada, aunque el enlace llegue desde una página web.

El QR lleva la dirección del servidor y una llave propia del celular (`msm_…`). La llave:

- se muestra una sola vez;
- en el servidor se guarda solo su huella SHA-256;
- en el teléfono queda cifrada con el Android Keystore (AES-256-GCM);
- se revoca desde el panel en cualquier momento, con **Desvincular**.

**Red:** en la oficina el servidor debe escuchar en la red local (`host = "0.0.0.0"` en `config.toml`).
Fuera de la oficina use HTTPS, por ejemplo con Cloudflare Tunnel. La app solo acepta HTTP sin cifrar
cuando el servidor está en una red privada (192.168.x.x, 10.x.x.x, 172.16–31.x.x o `.local`), así que
la llave nunca viaja sin cifrar por internet.

## Privacidad

- **Contactos:** solo se consultan dentro del teléfono para no molestar con números conocidos. Nunca se suben.
- **Copias de seguridad:** la vinculación y la lista de bloqueo quedan fuera de las copias en la nube y del traspaso a otro teléfono.
- **Archivos revisados:** nunca se abren ni se instalan. Con el celular vinculado se envían al servidor de la empresa, no a terceros; VirusTotal solo recibe la huella.
- **Llamadas:** si el análisis tarda, la llamada entra igual. Nunca se pierde una llamada legítima.
  País, ciudad y operador salen de una base incluida en la app, sin internet. El historial queda solo
  en el teléfono y se borra solo a los 30 días. A diferencia de Truecaller, la app no sube agendas, así
  que no conoce el nombre de desconocidos: solo los del directorio de la empresa.
- **Mensajes:** se revisan dentro del teléfono y no se envían a nadie. Los normales no se guardan; de los
  peligrosos queda el remitente y un extracto, solo en el teléfono, y se borran solos a los 30 días.
  De las notificaciones solo se leen las de apps de mensajería.
- **Operador:** es el operador original del número; si el dueño se cambió con portabilidad, puede ser otro.

## Directorio telefónico de la empresa

En el panel, **Celulares → Directorio telefónico**, un analista o administrador registra:

- **Confiables:** bancos, proveedores o la gerencia. En los celulares aparecen con su nombre y sin aviso de riesgo.
- **Estafas:** se rechazan automáticamente en todos los celulares vinculados.

Desde el celular, cualquier empleado puede **reportar** un número del historial o de **Revisar**. Al
llegar a 2 reportes de usuarios distintos se rechaza en toda la empresa. Un número marcado como confiable no cambia por
reportes. Los celulares descargan el directorio al abrir la app o actualizar, y funciona sin conexión.

## Compilar

Se necesita JDK 17 y Android SDK 35. También se puede abrir la carpeta con Android Studio.

```powershell
.\gradlew.bat assembleRelease        # APK en app\build\outputs\apk\release
.\gradlew.bat testDebugUnitTest      # pruebas de los analizadores y de la vinculación
.\gradlew.bat recordRoborazziDebug   # capturas de cada pantalla en app\build\capturas
```

**Firma:** el APK publicado se firma con una clave que no está en el repositorio. Su ruta y contraseña se
leen de `firma.properties` (`archivo`, `clave`, `alias`), que git ignora. Sin ese archivo, el APK de release
se firma con la clave de depuración: sirve para probar, no para publicar.

Las listas de marcas, acortadores y extensiones peligrosas salen del mismo `datos.py` del servidor. Para
actualizarlas, desde la raíz del repositorio:

```powershell
python herramientas\exportar_movil.py
```

## Estructura

```text
app/src/main/java/pe/mailsentry/mobile/
├── MailSentryApp.kt          Arranque: base local, bóveda y cliente del servidor
├── datos/
│   ├── seguro/Boveda.kt      Vinculación cifrada con el Android Keystore
│   ├── remotos/ClienteMailSentry.kt   API /api/v1 del servidor (OkHttp)
│   └── locales/              Lista de bloqueo (Room) y consulta de contactos
├── dominio/
│   ├── DatosAmenazas.kt      Generado desde datos.py
│   └── gestor/               Analizadores de enlaces, mensajes, archivos y teléfonos; IA del celular
│                             (ClasificadorIa) y asistente sin internet (AsistenteLocal)
├── servicio/                 Identificador de llamadas (CallScreeningService y ficha flotante),
│                             revisión de SMS (ReceptorSms) y de WhatsApp (LectorNotificaciones)
└── ui/                       Compose: MainActivity (permisos), AppViewModel, pantallas/
```
