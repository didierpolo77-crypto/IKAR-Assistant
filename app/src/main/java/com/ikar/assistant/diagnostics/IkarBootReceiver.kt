package com.ikar.assistant.diagnostics

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.ikar.assistant.security.FolderAuditScheduler
import com.ikar.assistant.security.InstalledAppScanScheduler
import com.ikar.assistant.security.MalwareBazaarStore
import com.ikar.assistant.security.MalwareBazaarSyncScheduler
import com.ikar.assistant.security.ThreatFoxScheduler
import com.ikar.assistant.security.ThreatFoxStore
import com.ikar.assistant.security.ThreatIntelScheduler
import com.ikar.assistant.security.ThreatIntelStore
import com.ikar.assistant.security.YaraForgeRulesScheduler

/**
 * Re-enqueues durable, deferrable protection jobs after reboot or app replacement.
 * It deliberately does not start a foreground service from the background.
 */
class IkarBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED &&
            action != Intent.ACTION_MY_PACKAGE_REPLACED &&
            action != Intent.ACTION_LOCKED_BOOT_COMPLETED
        ) return

        val app = context.applicationContext
        runCatching {
            InstalledAppScanScheduler.enable(app, app.getSharedPreferences(
                "ikar_protection_settings", Context.MODE_PRIVATE
            ).getString("scanFrequency", "daily") ?: "daily")
            FolderAuditScheduler.enable(app)
            YaraForgeRulesScheduler.enable(app)
            MalwareBazaarSyncScheduler.enable(app)
            if (MalwareBazaarStore.hasAuthKey(app)) MalwareBazaarSyncScheduler.updateNow(app)
            if (ThreatIntelStore.hasAuthKey(app)) {
                ThreatIntelScheduler.enable(app)
                ThreatIntelScheduler.updateNow(app)
            }
            if (ThreatFoxStore.hasKey(app)) {
                ThreatFoxScheduler.enable(app)
                ThreatFoxScheduler.updateNow(app)
            }
        }
    }
}
