package com.ikar.assistant.security

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DownloadedFileScannerVerdictTest {
    @Test
    fun nativeYaraCleanResultIsNotFlaggedAsMalware() {
        assertFalse(
            DownloadedFileScanner.isReportFlagged(
                "Aucun indicateur détecté par les moteurs exécutés — cela ne garantit pas l'absence de malware",
                emptyList()
            )
        )
    }

    @Test
    fun incompleteEngineCoverageIsNotMisclassifiedAsInfection() {
        assertFalse(
            DownloadedFileScanner.isReportFlagged(
                "Analyse partielle — aucun indicateur trouvé par les moteurs disponibles; libyara complet indisponible",
                emptyList()
            )
        )
    }

    @Test
    fun yaraMatchIsFlaggedForReview() {
        assertTrue(
            DownloadedFileScanner.isReportFlagged(
                "Règle YARA locale déclenchée — vérification recommandée",
                listOf("Règle YARA locale détectée")
            )
        )
    }

    @Test
    fun invalidFileIsFlaggedEvenWithoutAdditionalIndicators() {
        assertTrue(
            DownloadedFileScanner.isReportFlagged(
                "Fichier invalide ou non vérifiable",
                emptyList()
            )
        )
    }
}
