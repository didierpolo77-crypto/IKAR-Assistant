package com.ikar.assistant.security

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

data class InstalledAppScanSummary(
    val scannedPackages: Int,
    val scannedApkFiles: Int,
    val detections: List<String>,
    val unscanned: List<String>,
    val partial: List<String>,
    val heuristicFindings: Int
) {
    val hasDetections: Boolean get() = detections.isNotEmpty() || heuristicFindings > 0
}

/**
 * Offline background inspection of installed APK files.
 *
 * This is static analysis, not runtime behavior monitoring. Android does not
 * grant an ordinary app permission to silently uninstall or quarantine another
 * installed package; IKAR only alerts and opens the system app-details screen.
 */
object InstalledAppScanScheduler {
    private const val PERIODIC = "ikar_installed_apps_weekly_scan"
    private const val FULL_SCAN = "ikar_installed_apps_full_scan"

    fun enable(context: Context, frequency: String = "daily") {
        val manager = WorkManager.getInstance(context)
        val state = context.getSharedPreferences("ikar_installed_app_scan", Context.MODE_PRIVATE)
        if (frequency == "onDemand") {
            manager.cancelUniqueWork(PERIODIC)
            manager.cancelUniqueWork(FULL_SCAN)
            state.edit().putBoolean("protection_scheduled", false).putString("scan_frequency", frequency).apply()
            return
        }
        state.edit().putBoolean("protection_scheduled", true).putString("scan_frequency", frequency).apply()
        val intervalHours = if (frequency == "twiceDaily") 12L else 24L
        // Do not require a charger: otherwise periodic protection silently waits
        // until the phone is plugged in, even for the Strict profile.
        val constraints = Constraints.Builder()
            .setRequiresBatteryNotLow(true)
            .build()
        val request = PeriodicWorkRequestBuilder<InstalledAppScanWorker>(intervalHours, TimeUnit.HOURS)
            .setConstraints(constraints)
            .build()
        manager.enqueueUniquePeriodicWork(PERIODIC, ExistingPeriodicWorkPolicy.UPDATE, request)
    }

    fun scanAllNow(context: Context) {
        val request = OneTimeWorkRequestBuilder<InstalledAppScanWorker>().build()
        WorkManager.getInstance(context).enqueueUniqueWork(
            FULL_SCAN, ExistingWorkPolicy.KEEP, request
        )
    }

    fun scanPackage(context: Context, packageName: String) {
        if (packageName.isBlank() || packageName == context.packageName) return
        val key = MessageDigest.getInstance("SHA-256")
            .digest(packageName.toByteArray(Charsets.UTF_8))
            .take(12).joinToString("") { "%02x".format(it) }
        val request = OneTimeWorkRequestBuilder<InstalledAppScanWorker>()
            .setInputData(workDataOf(InstalledAppScanWorker.KEY_PACKAGE to packageName))
            .build()
        WorkManager.getInstance(context).enqueueUniqueWork(
            "ikar_installed_app_$key", ExistingWorkPolicy.REPLACE, request
        )
    }
}

class InstalledAppScanWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {
    companion object {
        const val KEY_PACKAGE = "package_name"
        private const val PREFS = "ikar_installed_app_scan"
        private const val CHANNEL = "ikar_antivirus_background"
    }

    override suspend fun doWork(): Result {
        return try {
            NativeYaraEngine.initialize()
            val targetPackage = inputData.getString(KEY_PACKAGE)
            val apps = installedApplications(targetPackage)
            var packagesScanned = 0
            var apkFilesScanned = 0
            var heuristicCount = 0
            val detections = mutableListOf<String>()
            val unscanned = mutableListOf<String>()
            val partial = mutableListOf<String>()

            for (app in apps) {
                if (app.packageName == applicationContext.packageName) continue
                val packageLabel = runCatching {
                    applicationContext.packageManager.getApplicationLabel(app).toString()
                }.getOrDefault(app.packageName)
                val apkPaths = buildList {
                    app.sourceDir?.takeIf { it.isNotBlank() }?.let(::add)
                    app.splitSourceDirs.orEmpty().filter { it.isNotBlank() }.forEach(::add)
                }.distinct()
                if (apkPaths.isEmpty()) {
                    unscanned += "$packageLabel — Android n'a fourni aucun chemin APK lisible."
                    continue
                }

                var packageHadReadableApk = false
                for (apkPath in apkPaths) {
                    val apk = File(apkPath)
                    if (!apk.isFile || !apk.canRead()) {
                        unscanned += "$packageLabel — APK inaccessible : ${apk.name}."
                        continue
                    }
                    packageHadReadableApk = true
                    try {
                        val result = inspectApk(packageLabel, app, apk)
                        apkFilesScanned++
                        if (result.detection != null) detections += result.detection
                        if (result.partial) partial += "$packageLabel — moteur YARA natif indisponible; analyse de sous-ensemble seulement : ${apk.name}."
                    } catch (error: Exception) {
                        unscanned += "$packageLabel — ${apk.name} : ${error.localizedMessage ?: error.javaClass.simpleName}."
                    }
                }
                if (packageHadReadableApk) packagesScanned++
            }

            if (targetPackage == null) {
                val spyware = SpywareScanner.scan(applicationContext)
                heuristicCount = spyware.findings.size
                spyware.findings.take(30).forEach { finding ->
                    detections += "Analyse des accès Android : ${finding.label} (${finding.packageName}) — risque ${finding.severity} ${finding.score}/100 : ${finding.reasons.take(3).joinToString("; ")}"
                }

                // Device-wide events are deliberately reported without attributing them to an app.
                val deviceBehavior = DeviceBehaviorAnalyzer.assess(
                    SharedStorageBehaviorMonitor.recentChangeCount(applicationContext),
                    SharedStorageBehaviorMonitor.recentInstallCount(applicationContext)
                )
                if (deviceBehavior.score > 0) {
                    detections += "Signal global non attribué : risque ${deviceBehavior.level} ${deviceBehavior.score}/100 — ${deviceBehavior.reasons.joinToString("; ")}"
                    heuristicCount++
                }
            }

            val summary = InstalledAppScanSummary(
                packagesScanned, apkFilesScanned, detections.distinct().take(50),
                unscanned.distinct().take(50), partial.distinct().take(50), heuristicCount
            )
            applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putLong("last_scan_at", System.currentTimeMillis())
                .putInt("last_packages_scanned", packagesScanned)
                .putInt("last_apk_files_scanned", apkFilesScanned)
                .putInt("last_detection_count", summary.detections.size)
                .putInt("last_unscanned_count", summary.unscanned.size)
                .putInt("last_partial_count", summary.partial.size)
                .putString("last_detections", summary.detections.joinToString("\n"))
                .putString("last_unscanned", summary.unscanned.joinToString("\n"))
                .putString("last_partial", summary.partial.joinToString("\n"))
                .putString("last_scope", targetPackage ?: "all_installed_apps")
                .apply()

            if (summary.hasDetections || summary.unscanned.isNotEmpty() || summary.partial.isNotEmpty()) {
                notifySummary(summary, targetPackage)
                AntivirusVoiceAnnouncer.announce(applicationContext, summary)
            }
            notifyScanCompleted(summary, targetPackage)
            Result.success()
        } catch (error: SecurityException) {
            Result.failure()
        } catch (error: Exception) {
            Result.retry()
        }
    }

    @Suppress("DEPRECATION")
    private fun installedApplications(packageName: String?): List<ApplicationInfo> {
        val pm = applicationContext.packageManager
        return if (packageName != null) {
            val info = if (Build.VERSION.SDK_INT >= 33) {
                pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0))
            } else {
                pm.getApplicationInfo(packageName, 0)
            }
            listOf(info)
        } else {
            if (Build.VERSION.SDK_INT >= 33) {
                pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
            } else {
                pm.getInstalledApplications(0)
            }
        }
    }

    private data class ApkInspection(val detection: String?, val partial: Boolean = false)

    private fun inspectApk(label: String, app: ApplicationInfo, file: File): ApkInspection {
        val cacheKey = MessageDigest.getInstance("SHA-256")
            .digest((app.packageName + "|" + file.absolutePath).toByteArray(Charsets.UTF_8))
            .take(12).joinToString("") { "%02x".format(it) }
        val ruleVersion = YaraForgeRulesStatus.version(applicationContext)
        val signature = "${app.packageName}:${app.sourceDir}:${app.flags}:${app.targetSdkVersion}:${file.length()}:${file.lastModified()}:$ruleVersion"
        val prefs = applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val savedSignature = prefs.getString("sig:$cacheKey", null)

        val hash: String
        val matches: List<String>
        val engineLabel: String
        if (signature == savedSignature) {
            hash = prefs.getString("hash:$cacheKey", null).orEmpty()
            matches = prefs.getString("matches:$cacheKey", "").orEmpty()
                .lineSequence().filter { it.isNotBlank() }.toList()
            engineLabel = prefs.getString("engine:$cacheKey", "YARA") ?: "YARA"
            if (!hash.matches(Regex("[a-f0-9]{64}"))) {
                return inspectUncached(label, app, file, cacheKey, signature)
            }
        } else {
            return inspectUncached(label, app, file, cacheKey, signature)
        }

        val knownHash = ThreatIntelStore.isKnownSha256(applicationContext, hash)
        val findings = mutableListOf<String>()
        if (knownHash) findings += "SHA-256 présent dans les indicateurs URLhaus"
        if (matches.isNotEmpty()) findings += "Règle(s) YARA déclenchée(s) : ${matches.joinToString(", ")}"
        malwareBazaarFinding(hash, matches, knownHash)?.let(findings::add)
        val detail = if (findings.isEmpty()) null else
            "$label (${app.packageName}) — ${file.name} : ${findings.joinToString("; ")}. Moteur : $engineLabel. Vérification humaine recommandée."
        if (detail != null) AntivirusScanHistory.record(
            applicationContext, "$label/${file.name}", hash,
            if (knownHash) "Correspondance SHA-256 URLhaus" else "Règle YARA déclenchée",
            listOf(engineLabel, "SHA-256", "URLhaus")
        )
        return ApkInspection(detail, engineLabel.contains("sous-ensemble", ignoreCase = true) || engineLabel.contains("indisponible", ignoreCase = true))
    }

    private fun inspectUncached(
        label: String,
        app: ApplicationInfo,
        file: File,
        cacheKey: String,
        signature: String
    ): ApkInspection {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().buffered().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                digest.update(buffer, 0, count)
            }
        }
        val hash = digest.digest().joinToString("") { "%02x".format(it) }
        val native = NativeYaraEngine.scan(applicationContext, file)
        val matches: List<String>
        val engine: String
        if (native.available) {
            matches = native.matches
            engine = "libyara natif officiel ARMv7"
        } else {
            matches = LocalYaraRuleEngine.scan(applicationContext, file).map { it.rule }
            engine = "Moteur YARA Kotlin compatible (sous-ensemble seulement); libyara indisponible : ${native.error ?: "inconnue"}"
        }
        applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString("sig:$cacheKey", signature)
            .putString("hash:$cacheKey", hash)
            .putString("matches:$cacheKey", matches.joinToString("\n"))
            .putString("engine:$cacheKey", engine)
            .apply()

        val knownHash = ThreatIntelStore.isKnownSha256(applicationContext, hash)
        val findings = mutableListOf<String>()
        if (knownHash) findings += "SHA-256 présent dans les indicateurs URLhaus"
        if (matches.isNotEmpty()) findings += "Règle(s) YARA déclenchée(s) : ${matches.joinToString(", ")}"
        malwareBazaarFinding(hash, matches, knownHash)?.let(findings::add)
        val detail = if (findings.isEmpty()) null else
            "$label (${app.packageName}) — ${file.name} : ${findings.joinToString("; ")}. Moteur : $engine. Vérification humaine recommandée."
        AntivirusScanHistory.record(
            applicationContext, "$label/${file.name}", hash,
            detail ?: "Aucun indicateur détecté par les règles locales disponibles",
            listOf("SHA-256", engine, "URLhaus")
        )
        return ApkInspection(detail, partial = !native.available)
    }

    /**
     * Enrich only positive local indicators. Clean APKs do not trigger network lookups.
     * Exact SHA-256 matches are distinguished from YARA-related sample families.
     */
    private fun malwareBazaarFinding(
        sha256: String,
        matchedRules: List<String>,
        knownUrlhausHash: Boolean
    ): String? {
        if (!knownUrlhausHash && matchedRules.isEmpty()) return null
        val report = MalwareBazaarClient.enrich(applicationContext, sha256, matchedRules)
        return when {
            report == null -> null
            report.exactHashMatch -> buildString {
                append("Correspondance exacte MalwareBazaar")
                report.family?.let { append(" — famille : ").append(it) }
                report.sampleName?.let { append(" — nom : ").append(it) }
                if (report.tags.isNotEmpty()) append(" — tags : ").append(report.tags.take(8).joinToString(", "))
            }
            report.relatedRuleFamilies.isNotEmpty() -> {
                val related = report.relatedRuleFamilies.entries.joinToString("; ") { (rule, families) ->
                    "$rule : ${families.take(5).joinToString(", ")}"
                }
                "Familles liées aux règles YARA (pas une identification exacte) : $related"
            }
            else -> report.status.take(180)
        }
    }

    /** Quiet completion notice proves that a scheduled background scan actually ran. */
    private fun notifyScanCompleted(summary: InstalledAppScanSummary, targetPackage: String?) {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(applicationContext, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return
        val channelId = "ikar_antivirus_scan_status"
        val manager = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(
                NotificationChannel(channelId, "État des analyses IKAR", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val message = buildString {
            append("${summary.scannedPackages} application(s), ${summary.scannedApkFiles} APK analysés.")
            if (summary.detections.isEmpty() && summary.heuristicFindings == 0) {
                append(" Aucun indicateur détecté par les contrôles exécutés.")
            } else {
                append(" ${summary.detections.size + summary.heuristicFindings} signal(aux) à examiner.")
            }
            if (summary.partial.isNotEmpty()) append(" Couverture partielle : ${summary.partial.size}.")
            if (summary.unscanned.isNotEmpty()) append(" Non analysés : ${summary.unscanned.size}.")
            if (targetPackage != null) append(" Paquet : $targetPackage.")
        }
        val notification = NotificationCompat.Builder(applicationContext, channelId)
            .setSmallIcon(android.R.drawable.ic_menu_info_details)
            .setContentTitle("IKAR — analyse en arrière-plan terminée")
            .setContentText(message)
            .setStyle(NotificationCompat.BigTextStyle().bigText(message))
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setAutoCancel(true)
            .build()
        NotificationManagerCompat.from(applicationContext).notify(3602, notification)
    }

    private fun notifySummary(summary: InstalledAppScanSummary, targetPackage: String?) {
        val prefs = applicationContext.getSharedPreferences("ikar_protection_settings", Context.MODE_PRIVATE)
        val classified = AntivirusAlertPolicy.classify(summary)
        val visible = classified.filter { alert ->
            val key = when (alert.severity) {
                AntivirusAlertSeverity.CRITICAL -> "notifyCritical"
                AntivirusAlertSeverity.HIGH -> "notifyHigh"
                AntivirusAlertSeverity.MODERATE -> "notifyModerate"
                AntivirusAlertSeverity.INFO -> "notifyInfo"
            }
            val defaultEnabled = alert.severity != AntivirusAlertSeverity.INFO
            prefs.getBoolean(key, defaultEnabled)
        }
        if (visible.isEmpty()) return
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(applicationContext, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return

        val highest = visible.minBy { it.severity.ordinal }.severity
        val sound = prefs.getBoolean("sound", true)
        val vibration = prefs.getBoolean("vibration", true)
        val channelId = "${CHANNEL}_s${if (sound) 1 else 0}_v${if (vibration) 1 else 0}"
        val manager = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(channelId, "Alertes antivirus IKAR", NotificationManager.IMPORTANCE_HIGH).apply {
                setSound(if (sound) android.media.RingtoneManager.getDefaultUri(android.media.RingtoneManager.TYPE_NOTIFICATION) else null,
                    android.media.AudioAttributes.Builder().setUsage(android.media.AudioAttributes.USAGE_NOTIFICATION).build())
                enableVibration(vibration)
                if (vibration) vibrationPattern = longArrayOf(0, 250, 150, 250)
            }
            manager.createNotificationChannel(channel)
        }
        val title = when (highest) {
            AntivirusAlertSeverity.CRITICAL -> "IKAR — correspondance critique détectée"
            AntivirusAlertSeverity.HIGH -> "IKAR — signal de menace élevé"
            AntivirusAlertSeverity.MODERATE -> "IKAR — activité suspecte à examiner"
            AntivirusAlertSeverity.INFO -> "IKAR — analyse incomplète"
        }
        val message = buildString {
            append("${summary.scannedPackages} applications et ${summary.scannedApkFiles} APK examinés.")
            append(" ${visible.size} alerte(s) correspondant aux niveaux activés.")
            if (targetPackage != null) append(" Paquet : $targetPackage.")
        }
        val details = visible.take(8).joinToString("\n") { "[${it.severity.name}] ${it.message}" }
        val notification = NotificationCompat.Builder(applicationContext, channelId)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(title)
            .setContentText(message)
            .setStyle(NotificationCompat.BigTextStyle().bigText("$message\n$details"))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()
        NotificationManagerCompat.from(applicationContext).notify(
            if (targetPackage == null) 3601 else targetPackage.hashCode(), notification
        )
    }
}
