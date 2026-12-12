package com.ikar.assistant.security

import android.content.Context
import android.speech.tts.TextToSpeech
import android.speech.tts.UtteranceProgressListener
import java.util.Locale

/** Best-effort French TTS announcements. Failure is recorded; notifications remain available. */
internal object AntivirusVoiceAnnouncer {
    private const val PREFS = "ikar_protection_settings"

    fun announce(context: Context, summary: InstalledAppScanSummary) {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (!prefs.getBoolean("announceByVoice", false)) return
        val visible = AntivirusAlertPolicy.classify(summary).filter { alert ->
            val key = when (alert.severity) {
                AntivirusAlertSeverity.CRITICAL -> "notifyCritical"
                AntivirusAlertSeverity.HIGH -> "notifyHigh"
                AntivirusAlertSeverity.MODERATE -> "notifyModerate"
                AntivirusAlertSeverity.INFO -> "notifyInfo"
            }
            prefs.getBoolean(key, alert.severity != AntivirusAlertSeverity.INFO)
        }
        if (visible.isEmpty()) return
        val severity = visible.minBy { it.severity.ordinal }.severity
        val spoken = when (severity) {
            AntivirusAlertSeverity.CRITICAL -> "Attention. IKAR a trouvé une correspondance exacte avec un échantillon malveillant connu. Vérification immédiate recommandée."
            AntivirusAlertSeverity.HIGH -> "Alerte de sécurité IKAR. Un indicateur de menace élevé a été détecté. Ouvre IKAR pour examiner les détails."
            AntivirusAlertSeverity.MODERATE -> "IKAR a détecté une activité inhabituelle qui mérite une vérification."
            AntivirusAlertSeverity.INFO -> "L'analyse de sécurité IKAR est incomplète. Certains éléments n'ont pas pu être vérifiés."
        }
        val appContext = context.applicationContext
        val engine = TextToSpeech(appContext) { status ->
            if (status != TextToSpeech.SUCCESS) {
                prefs.edit().putString("voice_status", "Synthèse vocale Android indisponible.").apply()
                runCatching { engineHolder?.shutdown() }
                return@TextToSpeech
            }
            val tts = engineHolder ?: return@TextToSpeech
            val language = tts.setLanguage(Locale.FRANCE)
            if (language == TextToSpeech.LANG_MISSING_DATA || language == TextToSpeech.LANG_NOT_SUPPORTED) {
                prefs.edit().putString("voice_status", "Voix française absente ou non prise en charge.").apply()
                tts.shutdown()
                engineHolder = null
                return@TextToSpeech
            }
            tts.setOnUtteranceProgressListener(object : UtteranceProgressListener() {
                override fun onStart(utteranceId: String?) = Unit
                override fun onDone(utteranceId: String?) {
                    prefs.edit().putString("voice_status", "Annonce vocale terminée.").apply()
                    tts.shutdown()
                    if (engineHolder === tts) engineHolder = null
                }
                @Deprecated("Deprecated in Java")
                override fun onError(utteranceId: String?) {
                    prefs.edit().putString("voice_status", "Échec de la synthèse vocale Android.").apply()
                    tts.shutdown()
                    if (engineHolder === tts) engineHolder = null
                }
            })
            val result = tts.speak(spoken, TextToSpeech.QUEUE_FLUSH, null, "ikar-security-alert")
            if (result == TextToSpeech.ERROR) {
                prefs.edit().putString("voice_status", "Impossible de lancer l'annonce vocale.").apply()
                tts.shutdown()
                if (engineHolder === tts) engineHolder = null
            } else {
                prefs.edit().putString("voice_status", "Annonce vocale en cours.").apply()
            }
        }
        engineHolder = engine
    }

    @Volatile private var engineHolder: TextToSpeech? = null
}
