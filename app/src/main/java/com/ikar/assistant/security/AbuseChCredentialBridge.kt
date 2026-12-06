package com.ikar.assistant.security

import android.content.Context

/**
 * Reuses an already saved abuse.ch Auth-Key across the three encrypted stores.
 * No key is generated, fetched from an untrusted source, logged, or exposed to Flutter.
 */
object AbuseChCredentialBridge {
    fun ensureShared(context: Context): Boolean {
        val app = context.applicationContext
        val existing = sequenceOf(
            runCatching { ThreatIntelStore.readAuthKey(app) }.getOrNull(),
            runCatching { ThreatFoxStore.readKey(app) }.getOrNull(),
            runCatching { MalwareBazaarStore.readAuthKey(app) }.getOrNull()
        ).firstOrNull { !it.isNullOrBlank() && it.length >= 16 } ?: return false

        return runCatching {
            if (ThreatIntelStore.readAuthKey(app) != existing) ThreatIntelStore.saveAuthKey(app, existing)
            if (ThreatFoxStore.readKey(app) != existing) ThreatFoxStore.saveKey(app, existing)
            if (MalwareBazaarStore.readAuthKey(app) != existing) MalwareBazaarStore.saveAuthKey(app, existing)

            check(ThreatIntelStore.readAuthKey(app) == existing)
            check(ThreatFoxStore.readKey(app) == existing)
            check(MalwareBazaarStore.readAuthKey(app) == existing)

            ThreatIntelScheduler.enable(app)
            ThreatFoxScheduler.enable(app)
            MalwareBazaarSyncScheduler.enable(app)
            true
        }.getOrDefault(false)
    }

    fun updateAll(context: Context): Boolean {
        val app = context.applicationContext
        if (!ensureShared(app)) return false
        ThreatIntelScheduler.updateNow(app)
        ThreatFoxScheduler.updateNow(app)
        MalwareBazaarSyncScheduler.updateNow(app)
        YaraForgeRulesScheduler.enable(app)
        YaraForgeRulesScheduler.updateNow(app)
        return true
    }
}
