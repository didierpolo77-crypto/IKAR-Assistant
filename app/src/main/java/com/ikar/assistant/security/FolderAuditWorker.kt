package com.ikar.assistant.security

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Environment
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.ikar.assistant.data.MemoryDatabase
import com.ikar.assistant.data.MemoryEntry
import java.util.concurrent.TimeUnit

object FolderAuditScheduler {
    private const val UNIQUE_WORK = "ikar_authorized_folder_audit"

    fun enable(context: Context) {
        val request = PeriodicWorkRequestBuilder<FolderAuditWorker>(15, TimeUnit.MINUTES).build()
        WorkManager.getInstance(context).enqueueUniquePeriodicWork(
            UNIQUE_WORK,
            ExistingPeriodicWorkPolicy.KEEP,
            request
        )
    }

    fun runNow(context: Context) {
        val request = OneTimeWorkRequestBuilder<FolderAuditWorker>().build()
        WorkManager.getInstance(context).enqueueUniqueWork(
            "ikar_authorized_folder_audit_event",
            ExistingWorkPolicy.KEEP,
            request
        )
    }

    fun scheduleAfterSharedFileChange(context: Context) {
        val request = OneTimeWorkRequestBuilder<FolderAuditWorker>()
            .setInitialDelay(2, TimeUnit.MINUTES)
            .build()
        WorkManager.getInstance(context).enqueueUniqueWork(
            "ikar_download_change_audit",
            ExistingWorkPolicy.REPLACE,
            request
        )
    }

    fun disable(context: Context) {
        WorkManager.getInstance(context).cancelUniqueWork(UNIQUE_WORK)
        WorkManager.getInstance(context).cancelUniqueWork("ikar_download_change_audit")
    }
}

class FolderAuditWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val prefs = applicationContext.getSharedPreferences("ikar_security_center", Context.MODE_PRIVATE)
        val monitorState = applicationContext.getSharedPreferences("ikar_background_file_monitor", Context.MODE_PRIVATE)
        val startedAt = System.currentTimeMillis()
        monitorState.edit().putLong("last_attempt_at", startedAt).putString("last_status", "Analyse en cours").apply()
        val broadStorageGranted = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
            Environment.isExternalStorageManager()
        val rawUri = prefs.getString("monitored_folder_uri", null)
        val uri = when {
            broadStorageGranted -> Uri.fromFile(Environment.getExternalStorageDirectory())
            prefs.getBoolean("folder_monitoring_enabled", false) && !rawUri.isNullOrBlank() ->
                runCatching { Uri.parse(rawUri) }.getOrNull() ?: return Result.failure()
            else -> {
                monitorState.edit()
                    .putLong("last_completed_at", System.currentTimeMillis())
                    .putString("last_status", "Inactif : autorise l'accès à tous les fichiers ou sélectionne un dossier à surveiller.")
                    .putString("scope", "aucun")
                    .apply()
                return Result.success()
            }
        }

        return try {
            val report = SecurityCenter.auditFolder(applicationContext, uri)
            val downloadScan = DownloadedFileScanner.scanTree(applicationContext, uri)
            monitorState.edit()
                .putLong("last_completed_at", System.currentTimeMillis())
                .putString("last_status", if (downloadScan.unscanned.isEmpty()) "Analyse terminée" else "Analyse partielle : certains fichiers n'ont pas pu être vérifiés")
                .putString("scope", if (broadStorageGranted) "stockage partagé accessible" else "dossier autorisé")
                .putInt("last_scanned_count", downloadScan.scanned)
                .putInt("last_flagged_count", downloadScan.flagged.size)
                .putInt("last_unscanned_count", downloadScan.unscanned.size)
                .putInt("last_behavior_changes", report.changed)
                .apply()
            val alert = report.alert || downloadScan.hasAlerts
            if (alert) {
                val details = buildList {
                    if (report.alert) add("Anti-ransomware : ${report.message} Ajouts ${report.added}, modifications ${report.modified}, suppressions ${report.removed}, extensions suspectes ${report.suspiciousNames.size}.")
                    if (downloadScan.flagged.isNotEmpty()) add("Fichiers avec indicateurs : ${downloadScan.flagged.joinToString("; ")}")
                    if (downloadScan.unscanned.isNotEmpty()) add("Fichiers non analysés : ${downloadScan.unscanned.joinToString("; ")}")
                }.joinToString(" ")
                val message = "Contrôle du dossier : ${downloadScan.scanned} nouveau(x) ou modifié(s) fichier(s) analysé(s). $details"
                MemoryDatabase.getInstance(applicationContext).memoryDao().insert(
                    MemoryEntry(type = "SECURITY_EVENT", content = "Alerte Web Shield / téléchargements — $message")
                )
                showAlert(message)
            }
            Result.success()
        } catch (error: SecurityException) {
            monitorState.edit()
                .putLong("last_completed_at", System.currentTimeMillis())
                .putString("last_status", "Accès refusé : autorisation de stockage à renouveler.")
                .putString("last_error", error.javaClass.simpleName)
                .apply()
            Result.failure()
        } catch (error: Exception) {
            monitorState.edit()
                .putLong("last_completed_at", System.currentTimeMillis())
                .putString("last_status", "Échec temporaire : nouvelle tentative programmée.")
                .putString("last_error", error.javaClass.simpleName)
                .apply()
            Result.retry()
        }
    }

    private fun showAlert(message: String) {
        val manager = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(
                NotificationChannel("ikar_security_alerts", "Alertes de sécurité IKAR", NotificationManager.IMPORTANCE_HIGH)
            )
        }
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(applicationContext, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return

        val notification = NotificationCompat.Builder(applicationContext, "ikar_security_alerts")
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("IKAR — alerte de sécurité")
            .setContentText(message)
            .setStyle(NotificationCompat.BigTextStyle().bigText(message))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()
        NotificationManagerCompat.from(applicationContext).notify(3501, notification)
    }
}
