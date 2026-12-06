package com.ikar.assistant.diagnostics

import android.app.KeyguardManager
import android.content.Context
import android.speech.tts.TextToSpeech
import java.util.Locale

/**
 * Optional local TTS for incoming app notifications.
 * Notification text is spoken only on explicit opt-in, never persisted or sent
 * over the network. OTP, authentication and financial notifications are masked.
 */
internal object NotificationVoiceAnnouncer {
    private const val PREFS = "ikar_notification_privacy"

    @Volatile private var engine: TextToSpeech? = null
    @Volatile private var pendingText: String? = null
    @Volatile private var initialized = false

    fun announce(
        context: Context,
        appLabel: String,
        title: String,
        body: String,
        classification: String
    ) {
        val app = context.applicationContext
        val prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (!prefs.getBoolean("read_notifications_aloud", false)) return

        // Do not disclose notification content through the speaker while locked.
        val keyguard = app.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        if (keyguard?.isKeyguardLocked == true) return

        val sensitive = classification.startsWith("Sensible", ignoreCase = true) ||
            classification.startsWith("Finances", ignoreCase = true)
        val safeText = if (sensitive) {
            "Notification sensible de $appLabel. Son contenu est masqué pour votre sécurité."
        } else {
            val cleanTitle = title.replace(Regex("\\s+"), " ").trim().take(100)
            val cleanBody = body.replace(Regex("\\s+"), " ").trim().take(260)
            listOf("Notification de $appLabel.", cleanTitle, cleanBody)
                .filter { it.isNotBlank() }
                .joinToString(". ")
        }.take(420)
        if (safeText.isBlank()) return

        synchronized(this) {
            pendingText = safeText
            if (engine != null && initialized) {
                speakPending()
                return
            }
            if (engine != null) return
            val created = TextToSpeech(app) { status ->
                synchronized(this) {
                    val current = engine ?: return@synchronized
                    if (status != TextToSpeech.SUCCESS) {
                        prefs.edit().putString("voice_read_status", "Synthèse vocale Android indisponible.").apply()
                        current.shutdown()
                        engine = null
                        initialized = false
                        return@synchronized
                    }
                    val language = current.setLanguage(Locale.FRANCE)
                    if (language == TextToSpeech.LANG_MISSING_DATA ||
                        language == TextToSpeech.LANG_NOT_SUPPORTED
                    ) {
                        prefs.edit().putString("voice_read_status", "Voix française absente ou non prise en charge.").apply()
                        current.shutdown()
                        engine = null
                        initialized = false
                        return@synchronized
                    }
                    initialized = true
                    speakPending()
                }
            }
            engine = created
        }
    }

    @Synchronized
    private fun speakPending() {
        val current = engine ?: return
        val text = pendingText ?: return
        pendingText = null
        val result = current.speak(text, TextToSpeech.QUEUE_FLUSH, null, "ikar-notification")
        val status = if (result == TextToSpeech.SUCCESS) {
            "Lecture vocale locale activée."
        } else {
            "Impossible de lire cette notification à voix haute."
        }
        // Persist only the status, never the notification title or body.
        // The listener owns the same private preferences namespace.
        current.setSpeechRate(1.0f)
        // No notification content is retained after handing it to Android TTS.
    }
}
