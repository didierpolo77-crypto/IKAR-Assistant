package com.ikar.assistant.diagnostics

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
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
 * Each task is isolated so one scheduler failure cannot suppress the others.
 */
class IkarBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED &&
            action != Intent.ACTION_MY_PACKAGE_REPLACED
        ) return

        val app = context.applicationContext
        val scanFrequency = app.getSharedPreferences(
            "ikar_protection_settings", Context.MODE_PRIVATE
        ).getString("scanFrequency", "daily") ?: "daily"

        scheduleStep(app, "installed_app_scan") {
            InstalledAppScanScheduler.enable(app, scanFrequency)
        }
        scheduleStep(app, "folder_audit") { FolderAuditScheduler.enable(app) }
        scheduleStep(app, "yara_forge_schedule") { YaraForgeRulesScheduler.enable(app) }
        scheduleStep(app, "yara_forge_update") { YaraForgeRulesScheduler.updateNow(app) }
        scheduleStep(app, "malwarebazaar_schedule") { MalwareBazaarSyncScheduler.enable(app) }
        scheduleStep(app, "malwarebazaar_update") {
            if (MalwareBazaarStore.hasAuthKey(app)) MalwareBazaarSyncScheduler.updateNow(app)
        }
        scheduleStep(app, "urlhaus_schedule_and_update") {
            if (ThreatIntelStore.hasAuthKey(app)) {
                ThreatIntelScheduler.enable(app)
                ThreatIntelScheduler.updateNow(app)
            }
        }
        scheduleStep(app, "threatfox_schedule_and_update") {
            if (ThreatFoxStore.hasKey(app)) {
                ThreatFoxScheduler.enable(app)
                ThreatFoxScheduler.updateNow(app)
            }
        }
    }

    private inline fun scheduleStep(context: Context, name: String, action: () -> Unit) {
        try {
            action()
        } catch (error: Exception) {
            Log.e("IKAR_BOOT", "Unable to schedule $name", error)
            recordFailure(context, name, error)
        } catch (error: LinkageError) {
            Log.e("IKAR_BOOT", "Native/linkage failure while scheduling $name", error)
            recordFailure(context, name, error)
        }
    }

    private fun recordFailure(context: Context, name: String, error: Throwable) {
        runCatching {
            val prefs = context.getSharedPreferences("ikar_startup_diagnostics", Context.MODE_PRIVATE)
            prefs.edit()
                .putString("last_boot_failed_step", name)
                .putString("last_boot_failure_type", error.javaClass.simpleName)
                .putString("last_boot_failure_message", error.message?.take(500) ?: "Erreur sans détail")
                .putLong("last_boot_failure_at", System.currentTimeMillis())
                .putInt("boot_failure_count", prefs.getInt("boot_failure_count", 0) + 1)
                .apply()
        }.onFailure { Log.e("IKAR_BOOT", "Unable to persist boot diagnostics", it) }
    }
}
