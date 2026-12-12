package com.ikar.assistant.security

enum class AntivirusAlertSeverity { CRITICAL, HIGH, MODERATE, INFO }

data class ClassifiedAntivirusAlert(
    val severity: AntivirusAlertSeverity,
    val message: String
)

/** Maps concrete scanner findings to the four user-configurable notification levels. */
internal object AntivirusAlertPolicy {
    fun classify(summary: InstalledAppScanSummary): List<ClassifiedAntivirusAlert> {
        val alerts = mutableListOf<ClassifiedAntivirusAlert>()
        summary.detections.forEach { finding ->
            val severity = when {
                finding.contains("Correspondance exacte MalwareBazaar", ignoreCase = true) ||
                    finding.contains("Malware identifié par empreinte SHA-256 — confirmation exacte", ignoreCase = true) ->
                    AntivirusAlertSeverity.CRITICAL
                finding.contains("Règle(s) YARA déclenchée(s)", ignoreCase = true) ||
                    finding.contains("SHA-256 présent dans les indicateurs URLhaus", ignoreCase = true) ||
                    finding.contains("risque élevé", ignoreCase = true) ||
                    finding.contains("risque HIGH", ignoreCase = true) ||
                    finding.contains("risque CRITICAL", ignoreCase = true) ->
                    AntivirusAlertSeverity.HIGH
                else -> AntivirusAlertSeverity.MODERATE
            }
            alerts += ClassifiedAntivirusAlert(severity, finding)
        }
        summary.unscanned.forEach {
            alerts += ClassifiedAntivirusAlert(AntivirusAlertSeverity.INFO, "Non analysé : $it")
        }
        summary.partial.forEach {
            alerts += ClassifiedAntivirusAlert(AntivirusAlertSeverity.INFO, "Couverture partielle : $it")
        }
        if (summary.heuristicFindings > 0 && summary.detections.isEmpty()) {
            alerts += ClassifiedAntivirusAlert(
                AntivirusAlertSeverity.MODERATE,
                "${summary.heuristicFindings} indicateur(s) comportemental(aux) nécessitent une vérification."
            )
        }
        return alerts
    }
}
