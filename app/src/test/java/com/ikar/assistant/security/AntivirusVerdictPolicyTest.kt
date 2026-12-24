package com.ikar.assistant.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AntivirusVerdictPolicyTest {
    @Test
    fun yaraMatchRequiresReviewWithoutRetiredFeedSignals() {
        assertEquals(
            "Règle YARA locale déclenchée — vérification recommandée",
            AntivirusVerdictPolicy.evaluate(
                malformed = false,
                yaraMatchCount = 1,
                otherIndicators = true,
                officialYaraAvailable = true
            )
        )
    }

    @Test
    fun malformedApkIsNotReportedAsMalwareOrClean() {
        assertEquals(
            "Fichier invalide ou non vérifiable",
            AntivirusVerdictPolicy.evaluate(
                malformed = true,
                yaraMatchCount = 0,
                otherIndicators = false,
                officialYaraAvailable = true
            )
        )
    }

    @Test
    fun yaraMatchRequiresReviewInsteadOfAutomaticQuarantine() {
        assertEquals(
            "Règle YARA locale déclenchée — vérification recommandée",
            AntivirusVerdictPolicy.evaluate(
                malformed = false,
                yaraMatchCount = 1,
                otherIndicators = false,
                officialYaraAvailable = true
            )
        )
    }

    @Test
    fun missingNativeYaraProducesPartialCoverageVerdict() {
        val verdict = AntivirusVerdictPolicy.evaluate(
            malformed = false,
            yaraMatchCount = 0,
            otherIndicators = false,
            officialYaraAvailable = false
        )
        assertTrue(verdict.startsWith("Analyse partielle"))
    }

    @Test
    fun noMatchesWithNativeYaraDoesNotClaimAbsoluteSafety() {
        val verdict = AntivirusVerdictPolicy.evaluate(
            malformed = false,
            yaraMatchCount = 0,
            otherIndicators = false,
            officialYaraAvailable = true
        )
        assertTrue(verdict.contains("ne garantit pas l'absence de malware"))
    }
}
