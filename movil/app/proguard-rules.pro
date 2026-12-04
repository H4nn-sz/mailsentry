# Room: las entidades y DAO se generan por KSP y ya traen sus reglas.
# libphonenumber carga sus metadatos por nombre de recurso.
-keep class com.google.i18n.phonenumbers.** { *; }
-dontwarn com.google.i18n.phonenumbers.**
# OkHttp
-dontwarn okhttp3.internal.platform.**
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**
