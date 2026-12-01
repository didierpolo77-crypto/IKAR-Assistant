package com.ikar.assistant

import android.content.ComponentName
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Environment
import android.os.Bundle
import android.provider.Settings
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import com.ikar.assistant.diagnostics.IkarNotificationListener
import com.ikar.assistant.security.AppNetworkUsageMonitor
import com.ikar.assistant.security.FolderAuditScheduler
import com.ikar.assistant.security.MalwareBazaarStore
import com.ikar.assistant.security.MalwareBazaarSyncScheduler
import com.ikar.assistant.security.NativeYaraEngine
import com.ikar.assistant.security.SecurityCenter
import com.ikar.assistant.security.SharedStorageBehaviorMonitor
import com.ikar.assistant.security.YaraForgeRulesScheduler

/**
 * Flutter is the sole launcher UI.
 *
 * Android services and security engines remain native implementation details;
 * the former Compose screens are no longer an Activity or launcher fallback.
 */
class MainActivity : FlutterActivity() {
    private val channelName = "com.ikar.assistant/native"
    private val downloadFolderRequestCode = 7401

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Preserve native security initialization while the presentation moves to Flutter.
        NativeYaraEngine.initialize()
        // WorkManager persists this schedule; the worker stays idle until the user authorizes a folder.
        FolderAuditScheduler.enable(this)
        YaraForgeRulesScheduler.enable(this)
        YaraForgeRulesScheduler.updateNow(this)
        MalwareBazaarSyncScheduler.enable(this)
        if (MalwareBazaarStore.hasAuthKey(this)) {
            MalwareBazaarSyncScheduler.updateNow(this)
        }

        if (SecurityCenter.isEmergency(this)) {
            window.setFlags(
                android.view.WindowManager.LayoutParams.FLAG_SECURE,
                android.view.WindowManager.LayoutParams.FLAG_SECURE
            )
        }
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, channelName)
            .setMethodCallHandler(::handleNativeMethod)
    }

    override fun onStart() {
        super.onStart()
        SharedStorageBehaviorMonitor.start(this)
    }

    override fun onStop() {
        SharedStorageBehaviorMonitor.stop()
        super.onStop()
    }

    private fun handleNativeMethod(call: MethodCall, result: MethodChannel.Result) {
        try {
            val data: Any = when (call.method) {
                "getDeviceInfo" -> deviceInfo()
                "getSecurityCapabilities" -> securityCapabilities()
                "getFirewallStatus" -> firewallStatus()
                "getDownloadMonitoringStatus" -> downloadMonitoringStatus()
                "getStorageAccessStatus" -> storageAccessStatus()
                "requestAllFilesAccess" -> requestAllFilesAccess()
                "chooseDownloadFolder" -> {
                    val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        addFlags(Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
                    }
                    startActivityForResult(intent, downloadFolderRequestCode)
                    mapOf("pickerOpened" to true)
                }
                "getNotificationAccessStatus" -> mapOf(
                    "enabled" to isNotificationListenerEnabled()
                )
                "getUsageAccessStatus" -> mapOf(
                    "enabled" to AppNetworkUsageMonitor.hasUsageAccess(this)
                )
                "openNotificationAccessSettings" -> {
                    startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                    mapOf("opened" to true)
                }
                "openUsageAccessSettings" -> {
                    startActivity(AppNetworkUsageMonitor.usageSettingsIntent())
                    mapOf("opened" to true)
                }
                else -> {
                    result.notImplemented()
                    return
                }
            }
            result.success(mapOf("ok" to true, "data" to data))
        } catch (error: Exception) {
            result.success(
                mapOf(
                    "ok" to false,
                    "error" to mapOf(
                        "code" to (error.javaClass.simpleName.ifBlank { "NATIVE_ERROR" }),
                        "message" to (error.localizedMessage ?: "Erreur Android inconnue")
                    )
                )
            )
        }
    }


    @Deprecated("Deprecated by Android, retained for the SAF result contract.")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != downloadFolderRequestCode || resultCode != RESULT_OK) return
        val treeUri: Uri = data?.data ?: return
        val grantedFlags = data.flags and
            (Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
        try {
            contentResolver.takePersistableUriPermission(treeUri, grantedFlags)
            getSharedPreferences("ikar_security_center", MODE_PRIVATE).edit()
                .putString("monitored_folder_uri", treeUri.toString())
                .putBoolean("folder_monitoring_enabled", true)
                .apply()
            FolderAuditScheduler.enable(this)
            FolderAuditScheduler.runNow(this)
        } catch (_: SecurityException) {
            getSharedPreferences("ikar_security_center", MODE_PRIVATE).edit()
                .putBoolean("folder_monitoring_enabled", false)
                .apply()
        }
    }

    private fun downloadMonitoringStatus(): Map<String, Any> {
        val prefs = getSharedPreferences("ikar_security_center", MODE_PRIVATE)
        val configured = !prefs.getString("monitored_folder_uri", null).isNullOrBlank()
        return mapOf(
            "enabled" to (configured && prefs.getBoolean("folder_monitoring_enabled", false)),
            "folderAuthorized" to configured,
            "schedule" to "WorkManager — périodicité minimale Android de 15 minutes",
            "scope" to "Uniquement le dossier partagé choisi par l’utilisateur"
        )
    }


    private fun storageAccessStatus(): Map<String, Any> {
        val granted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Environment.isExternalStorageManager()
        } else {
            true
        }
        return mapOf(
            "allFilesAccessGranted" to granted,
            "permissionName" to "Accès à tous les fichiers",
            "scope" to "Stockage partagé accessible ; Android conserve des zones privées et restreintes.",
            "limitations" to listOf(
                "L’accès spécial ne donne pas accès aux données privées des autres applications.",
                "Android restreint notamment certains contenus de Android/data et Android/obb.",
                "L’analyse reste limitée aux fichiers que le système autorise à lire."
            )
        )
    }

    private fun requestAllFilesAccess(): Map<String, Any> {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
            !Environment.isExternalStorageManager()
        ) {
            val intent = Intent(
                Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                Uri.parse("package:$packageName")
            )
            startActivity(intent)
            return mapOf("settingsOpened" to true)
        }
        return mapOf("settingsOpened" to false, "alreadyGranted" to true)
    }

    private fun deviceInfo(): Map<String, Any> {
        val packageInfo = packageManager.getPackageInfo(packageName, 0)
        val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            packageInfo.longVersionCode
        } else {
            @Suppress("DEPRECATION")
            packageInfo.versionCode.toLong()
        }
        return mapOf(
            "androidSdk" to Build.VERSION.SDK_INT,
            "supportedAbis" to Build.SUPPORTED_ABIS.toList(),
            "appVersion" to (packageInfo.versionName ?: "inconnue"),
            "versionCode" to versionCode,
            "packageName" to packageName
        )
    }

    private fun securityCapabilities(): Map<String, Any> {
        val yaraAvailable = NativeYaraEngine.isAvailable()
        val rules = if (yaraAvailable) {
            runCatching {
                NativeYaraEngine.rulesDirectory(this).walkTopDown().count {
                    it.isFile && (it.extension.equals("yar", true) || it.extension.equals("yara", true))
                }
            }.getOrDefault(0)
        } else {
            0
        }
        return mapOf(
            "yaraNativeAvailable" to yaraAvailable,
            "yaraRuleFiles" to rules,
            "notificationListenerEnabled" to isNotificationListenerEnabled(),
            "usageAccessGranted" to AppNetworkUsageMonitor.hasUsageAccess(this),
            "vpnConsentGranted" to (VpnService.prepare(this) == null)
        )
    }

    private fun firewallStatus(): Map<String, Any> {
        val consentGranted = VpnService.prepare(this) == null
        val running = getSharedPreferences("ikar_security_center", MODE_PRIVATE)
            .getBoolean("dns_firewall_running", false)
        return mapOf(
            "vpnConsentGranted" to consentGranted,
            "dnsFirewallRunning" to running,
            "mode" to "IPv4 DNS uniquement",
            "limitations" to listOf(
                "Le tunnel ne déchiffre pas le HTTPS.",
                "Le DNS IPv6, DoH, DoT et les connexions directes peuvent contourner ce filtrage.",
                "Ce statut ne représente pas un pare-feu réseau par application."
            )
        )
    }

    private fun isNotificationListenerEnabled(): Boolean {
        val enabled = Settings.Secure.getString(
            contentResolver,
            "enabled_notification_listeners"
        ).orEmpty()
        val expected = ComponentName(this, IkarNotificationListener::class.java)
        return enabled.split(':').any { entry ->
            ComponentName.unflattenFromString(entry) == expected
        }
    }
}
