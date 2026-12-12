package com.ikar.assistant.security

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class YaraRuleInventoryTest {
    @Test
    fun bundledIkarStarterRuleIsNotCountedAsYaraForge() {
        val root = createTempDir(prefix = "ikar-yara-inventory-")
        try {
            val starter = File(root, "ikar-starter-rules.yar").apply { writeText("rule starter { condition: true }") }
            assertTrue(YaraRuleInventory.isRuleFile(starter))
            assertFalse(YaraRuleInventory.isForgeRuleFile(starter))
            assertEquals(0, YaraRuleInventory.files(root).count(YaraRuleInventory::isForgeRuleFile))
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun nestedForgeRulesAreCountedSeparatelyFromLocalRules() {
        val root = createTempDir(prefix = "ikar-yara-inventory-")
        try {
            File(root, "ikar-local-rules.yar").writeText("rule local { condition: true }")
            val community = File(root, "community/family").apply { mkdirs() }
            File(community, "trojan.yara").writeText("rule trojan { condition: true }")
            File(root, "README.md").writeText("metadata")
            val files = YaraRuleInventory.files(root)
            assertEquals(2, files.size)
            assertEquals(1, files.count(YaraRuleInventory::isForgeRuleFile))
        } finally {
            root.deleteRecursively()
        }
    }
}
