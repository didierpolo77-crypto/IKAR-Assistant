package com.ikar.assistant.security

/**
 * Conservative heuristic for explicitly user-authorized folder snapshots.
 * It detects bursts of changes, not encryption itself or the responsible app.
 */
object RansomwareActivityPolicy {
    data class Assessment(val alert: Boolean, val message: String)

    fun assess(
        baselineExists: Boolean,
        inspected: Int,
        added: Int,
        modified: Int,
        removed: Int,
        suspiciousNames: List<String>
    ): Assessment {
        if (!baselineExists) {
            return Assessment(false, "Référence créée. Les prochains audits compareront les ajouts, modifications et suppressions.")
        }
        val changed = added + modified + removed
        val ratioBurst = inspected > 0 && changed >= 15 && changed * 100 / inspected >= 20
        val burst = suspiciousNames.isNotEmpty() || removed >= 10 || modified >= 20 || changed >= 30 || ratioBurst
        if (suspiciousNames.isNotEmpty()) {
            return Assessment(true, "ALERTE : extension associée à un chiffrement suspect détectée. Vérifie les fichiers sans les ouvrir.")
        }
        if (burst) {
            return Assessment(true, "ALERTE : volume inhabituel de changements détecté. IKAR ne peut pas confirmer un ransomware ; vérifie immédiatement les fichiers et sauvegardes.")
        }
        val watch = removed >= 3 || modified >= 8 || changed >= 12
        return if (watch) {
            Assessment(false, "Activité inhabituelle mais sous le seuil d'alerte : surveille ce dossier et relance un audit.")
        } else {
            Assessment(false, "Aucun changement massif détecté lors de cet audit.")
        }
    }
}
