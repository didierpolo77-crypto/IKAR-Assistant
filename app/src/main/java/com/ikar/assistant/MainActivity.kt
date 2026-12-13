package com.ikar.assistant

import android.content.ComponentName
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Environment
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import com.ikar.assistant.ai.OfflineChatEngine
import com.ikar.assistant.diagnostics.IkarNotificationListener
import com.ikar.assistant.security.ActionSafetyPolicy
import com.ikar.assistant.security.AppNetworkUsageMonitor
import com.ikar.assistant.security.AntivirusScanHistory
import com.ikar.assistant.security.FileQuarantineStore
import com.ikar.assistant.security.FileScanner
import com.ikar.assistant.security.FirewallTelemetryStore
import com.ikar.assistant.security.DeviceTelemetryScheduler
import com.ikar.assistant.security.IkarBase44DeviceSession
import com.ikar.assistant.security.HevNativeFlowCallback
import com.ikar.assistant.security.HevSocks5TunnelBridge
import com.ikar.assistant.security.FolderAuditScheduler
import com.ikar.assistant.security.IkarDnsFirewallService
import com.ikar.assistant.security.IkarFirewallRuleStore
import com.ikar.assistant.security.IkarNetworkPolicyEngine
import com.ikar.assistant.security.InstalledAppScanScheduler
import com.ikar.assistant.security.MalwareBazaarStore
import com.ikar.assistant.security.MalwareBazaarSyncScheduler
import com.ikar.assistant.security.MalwareBazaarIntelStore
import com.ikar.assistant.security.ThreatIntelStore
import com.ikar.assistant.security.ThreatIntelScheduler
import com.ikar.assistant.security.ThreatFoxStore
import com.ikar.assistant.security.ThreatFoxScheduler
import com.ikar.assistant.security.NativeYaraEngine
import com.ikar.assistant.security.RansomwareRecoveryVault
import com.ikar.assistant.security.SecurityCenter
import com.ikar.assistant.security.SharedStorageBehaviorMonitor
import com.ikar.assistant.security.YaraForgeRulesScheduler
import com.ikar.assistant.security.YaraForgeRulesStatus
import com.ikar.assistant.security.PublicIntelScheduler
import com.ikar.assistant.security.PublicIntelStore
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Executors

/**
 * Flutter is the sole launcher UI. Android security engines remain native.
 * Flutter actions exposed here call real platform services and report failures.
 */
class MainActivity : FlutterActivity() {
    private val channelName = "com.ikar.assistant/native"
    private val downloadFolderRequestCode = 7401
    private val scanFileRequestCode = 7402
    private val backupFileRequestCode = 7403
    private val restoreFolderRequestCode = 7404
    private val firewallConsentRequestCode = 7405
    private val notificationPermissionRequestCode = 7406
    private val io = Executors.newSingleThreadExecutor()
    private val startupIo = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())
    private var pendingActionResult: MethodChannel.Result? = null
    private var pendingBackupId: String? = null
    @Volatile private var cachedFirebaseIdToken: String? = null
    @Volatile private var cachedFirebaseIdTokenExpiryMs: Long = 0L

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Apply the emergency privacy flag immediately on the main thread.
        startupStep("emergency_window_policy") {
            if (SecurityCenter.isEmergency(this)) {
                window.setFlags(
                    android.view.WindowManager.LayoutParams.FLAG_SECURE,
                    android.view.WindowManager.LayoutParams.FLAG_SECURE
                )
            }
        }

        // Defer optional/native subsystems and WorkManager/network scheduling until
        // after Flutter's first frame. A slow provider, native init, or OEM scheduler
        // must not block Activity.onCreate and make the launcher appear to crash.
        mainHandler.postDelayed({
            startupIo.execute {
            startupStep("native_yara") { NativeYaraEngine.initialize() }
            startupStep("installed_app_scan_schedule") {
                val frequency = protectionSettings()["scanFrequency"] as String
                InstalledAppScanScheduler.enable(this, frequency)
                // Do not launch a full installed-app scan while the launcher is opening.
                // The scheduler handles periodic work; a user can request an immediate scan
                // from the Antivirus screen after the UI is ready.
            }
            startupStep("firewall_telemetry") { FirewallTelemetryStore.initialize(this) }
            startupStep("base44_telemetry_schedule") {
                // Avoid creating a failing background job before the device is paired.
                if (IkarBase44DeviceSession.readToken(this) != null) {
                    DeviceTelemetryScheduler.enable(this)
                    DeviceTelemetryScheduler.syncNow(this)
                }
            }
            startupStep("folder_audit_schedule") { FolderAuditScheduler.enable(this) }
            startupStep("yara_rules_schedule") { YaraForgeRulesScheduler.enable(this) }
            startupStep("yara_rules_update_enqueue") { YaraForgeRulesScheduler.updateNow(this) }
            startupStep("public_intel_daily_schedule") { PublicIntelScheduler.enable(this) }
            startupStep("public_intel_initial_sync") { PublicIntelScheduler.updateNow(this) }
            // Abuse.ch feeds were retired from the IKAR data plan; no network update is started here.
            }
        }, 1200L)
    }

    /**
     * Records startup failures locally while allowing independent modules and the
     * Flutter UI to continue. A failed module is not reported as operational.
     */
    private inline fun startupStep(name: String, action: () -> Unit) {
        try {
            action()
            getSharedPreferences("ikar_startup_diagnostics", MODE_PRIVATE).edit()
                .putString("last_successful_step", name)
                .putLong("last_success_at", System.currentTimeMillis())
                .apply()
            appendStartupEvent(name, true, null)
        } catch (error: Exception) {
            recordStartupFailure(name, error)
        } catch (error: LinkageError) {
            // Isolate native linkage failures without swallowing VM-fatal errors.
            recordStartupFailure(name, error)
        }
    }

    private fun recordStartupFailure(name: String, error: Throwable) {
        Log.e("IKAR_STARTUP", "Startup step failed: $name", error)
        appendStartupEvent(name, false, error)
        runCatching {
            val prefs = getSharedPreferences("ikar_startup_diagnostics", MODE_PRIVATE)
            prefs.edit()
                .putString("last_failed_step", name)
                .putString("last_failure_type", error.javaClass.simpleName)
                .putString("last_failure_message", error.message?.take(500) ?: "Erreur sans détail")
                .putLong("last_failure_at", System.currentTimeMillis())
                .putInt("failure_count", prefs.getInt("failure_count", 0) + 1)
                .apply()
        }.onFailure { Log.e("IKAR_STARTUP", "Unable to persist startup diagnostics", it) }
    }

    /** Keep a bounded, local-only timeline so intermittent startup failures are diagnosable. */
    private fun appendStartupEvent(step: String, success: Boolean, error: Throwable?) {
        runCatching {
            val prefs = getSharedPreferences("ikar_startup_diagnostics", MODE_PRIVATE)
            val events = runCatching {
                JSONArray(prefs.getString("recent_events", "[]") ?: "[]")
            }.getOrDefault(JSONArray())
            val event = JSONObject().apply {
                put("step", step)
                put("success", success)
                put("at", System.currentTimeMillis())
                if (error != null) {
                    put("errorType", error.javaClass.simpleName)
                    put("message", error.message?.take(300) ?: "Erreur sans détail")
                }
            }
            events.put(event)
            val bounded = JSONArray()
            val first = (events.length() - 40).coerceAtLeast(0)
            for (index in first until events.length()) {
                events.optJSONObject(index)?.let(bounded::put)
            }
            prefs.edit().putString("recent_events", bounded.toString()).apply()
        }.onFailure { Log.e("IKAR_STARTUP", "Unable to append startup event", it) }
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, channelName)
            .setMethodCallHandler(::handleNativeMethod)
    }

    override fun onStart() {
        super.onStart()
        startupStep("shared_storage_monitor_start") { SharedStorageBehaviorMonitor.start(this) }
    }

    override fun onStop() {
        runCatching { SharedStorageBehaviorMonitor.stop() }
            .onFailure { Log.e("IKAR_STARTUP", "Unable to stop shared-storage monitor cleanly", it) }
        super.onStop()
    }

    private fun protectionSettings(): Map<String, Any> {
        val prefs = getSharedPreferences("ikar_protection_settings", MODE_PRIVATE)
        return mapOf(
            "profile" to (prefs.getString("profile", "balanced") ?: "balanced"),
            "notifyCritical" to prefs.getBoolean("notifyCritical", true),
            "notifyHigh" to prefs.getBoolean("notifyHigh", true),
            "notifyModerate" to prefs.getBoolean("notifyModerate", true),
            "notifyInfo" to prefs.getBoolean("notifyInfo", false),
            "sound" to prefs.getBoolean("sound", true),
            "vibration" to prefs.getBoolean("vibration", true),
            "announceByVoice" to prefs.getBoolean("announceByVoice", false),
            "scanFrequency" to (prefs.getString("scanFrequency", "daily") ?: "daily")
        )
    }

    private fun saveProtectionSettings(settings: Map<String, Any?>) {
        val prefs = getSharedPreferences("ikar_protection_settings", MODE_PRIVATE)
        prefs.edit().apply {
            (settings["profile"] as? String)
                ?.takeIf { it in setOf("balanced", "reinforced", "strict", "custom") }
                ?.let { putString("profile", it) }
            listOf("notifyCritical", "notifyHigh", "notifyModerate", "notifyInfo", "sound", "vibration", "announceByVoice").forEach { key ->
                (settings[key] as? Boolean)?.let { putBoolean(key, it) }
            }
            (settings["scanFrequency"] as? String)
                ?.takeIf { it in setOf("daily", "twiceDaily", "onDemand") }
                ?.let { putString("scanFrequency", it) }
        }.apply()
        InstalledAppScanScheduler.enable(this, protectionSettings()["scanFrequency"] as String)
    }

    private fun handleNativeMethod(call: MethodCall, result: MethodChannel.Result) {
        try {
            when (call.method) {
                "chat" -> {
                    val question = call.argument<String>("message")?.trim().orEmpty()
                    if (question.isBlank()) {
                        fail(result, "EMPTY_MESSAGE", "Écris une question avant de l’envoyer.")
                    } else {
                        val history = call.argument<List<Map<String, Any?>>>("history").orEmpty()
                        io.execute {
                            val response = runCatching { requestOnlineAssistant(question, history) }
                                .getOrElse { error ->
                                    mapOf(
                                        "answer" to OfflineChatEngine.answer(question, emptyList()),
                                        "mode" to "offline-fallback",
                                        "fallbackReason" to (error.localizedMessage ?: "Service IA indisponible")
                                    )
                                }
                            mainHandler.post { respond(result, response) }
                        }
                    }
                }
                "saveAiApiToken" -> {
                    val token = call.argument<String>("token")?.trim().orEmpty()
                    if (token.length < 16) fail(result, "INVALID_AI_TOKEN", "Le jeton API semble trop court.")
                    else {
                        saveAiApiToken(token)
                        respond(result, mapOf("configured" to true, "endpoint" to AI_CHAT_ENDPOINT))
                    }
                }
                "saveAiProvider" -> {
                    val provider = call.argument<String>("provider")?.trim()?.lowercase().orEmpty()
                    if (provider !in setOf("gemini", "huggingface")) {
                        fail(result, "INVALID_AI_PROVIDER", "Choisis Gemini ou Hugging Face.")
                    } else {
                        getSharedPreferences(AI_PREFS, MODE_PRIVATE).edit().putString(AI_PROVIDER_KEY, provider).apply()
                        respond(result, mapOf("saved" to true, "provider" to provider))
                    }
                }
                "getAiApiStatus" -> respond(result, mapOf(
                    "configured" to (hasFirebaseAuthConfig() || readAiApiToken() != null),
                    "authentication" to if (hasFirebaseAuthConfig()) "firebase-anonymous" else "legacy-token",
                    "provider" to (getSharedPreferences(AI_PREFS, MODE_PRIVATE).getString(AI_PROVIDER_KEY, "gemini") ?: "gemini"),
                    "endpoint" to AI_CHAT_ENDPOINT,
                    "healthEndpoint" to AI_HEALTH_ENDPOINT
                ))
                "testAiConnection" -> io.execute {
                    val test = runCatching {
                        check(hasFirebaseAuthConfig() || readAiApiToken() != null) {
                            "Authentification Firebase non configurée et aucun ancien jeton IKAR disponible."
                        }
                        val provider = getSharedPreferences(AI_PREFS, MODE_PRIVATE)
                            .getString(AI_PROVIDER_KEY, "gemini") ?: "gemini"
                        val health = checkAiProviderHealth(provider)
                        val response = requestOnlineAssistant("Réponds uniquement par OK.", emptyList())
                        check(response["mode"] == "online") { "Vercel est accessible (${health["status"]}), mais le fournisseur $provider n'a pas répondu en ligne." }
                        response + mapOf("provider" to provider, "serverModel" to (health["model"] ?: "inconnu"))
                    }
                    mainHandler.post {
                        test.onSuccess { response ->
                            respond(result, mapOf(
                                "connected" to true,
                                "model" to (response["model"] ?: "Modèle distant")
                            ))
                        }.onFailure { error ->
                            fail(result, "AI_CONNECTION_FAILED", error.localizedMessage ?: "Connexion au modèle IA impossible.")
                        }
                    }
                }
                "getProtectionSettings" -> respond(result, protectionSettings())
                "saveProtectionSettings" -> {
                    val settings = call.argument<Map<String, Any?>>("settings")
                    if (settings == null) fail(result, "INVALID_PROTECTION_SETTINGS", "Paramètres de protection manquants.")
                    else { saveProtectionSettings(settings); respond(result, protectionSettings()) }
                }
                "getDeviceInfo" -> respond(result, deviceInfo())
                "pairBase44Device" -> {
                    val code = call.argument<String>("code").orEmpty()
                    io.execute {
                        val paired = runCatching { IkarBase44DeviceSession.pair(this, code) }
                        mainHandler.post {
                            paired.onSuccess {
                                DeviceTelemetryScheduler.enable(this)
                                DeviceTelemetryScheduler.syncNow(this)
                                respond(result, it)
                            }.onFailure { error ->
                                fail(result, "BASE44_PAIRING_FAILED", error.localizedMessage ?: "Appairage Base44 impossible.")
                            }
                        }
                    }
                }
                "syncDeviceTelemetry" -> {
                    DeviceTelemetryScheduler.syncNow(this)
                    respond(result, mapOf("queued" to true, "intervalMinutes" to 15))
                }
                "getPublicIntelStatus" -> respond(result, mapOf(
                    "hashCount" to PublicIntelStore.hashCount(this),
                    "cveCount" to PublicIntelStore.cveCount(this),
                    "generatedAt" to PublicIntelStore.generatedAt(this),
                    "status" to PublicIntelStore.status(this)
                ))
                "syncPublicIntelNow" -> {
                    PublicIntelScheduler.updateNow(this)
                    respond(result, mapOf("queued" to true, "status" to PublicIntelStore.status(this)))
                }
                "getBase44TelemetryStatus" -> {
                    val prefs = getSharedPreferences("ikar_base44_telemetry", MODE_PRIVATE)
                    respond(result, mapOf(
                        "lastSuccessAt" to prefs.getLong("last_success_at", 0L),
                        "lastAttemptAt" to prefs.getLong("last_attempt_at", 0L),
                        "status" to (prefs.getString("last_status", "Pas encore synchronisé.") ?: "Pas encore synchronisé."),
                        "deviceId" to (prefs.getString("last_device_id", "") ?: ""),
                        "paired" to (IkarBase44DeviceSession.readToken(this) != null)
                    ))
                }
                "executeAgentAction" -> {
                    val actionId = call.argument<String>("actionId")?.trim()?.lowercase().orEmpty()
                    val confirmed = call.argument<Boolean>("confirmed") == true
                    val parameters = call.argument<Map<String, Any?>>("parameters").orEmpty()
                    val assessment = ActionSafetyPolicy.assess(actionId)
                    if (actionId !in setOf("device_status", "protection_status", "open_app")) {
                        fail(result, "AGENT_ACTION_NOT_ALLOWED", "Cette action n'appartient pas au catalogue autorisé.")
                    } else if (assessment.requiresConfirmation && !confirmed) {
                        fail(result, "AGENT_CONFIRMATION_REQUIRED", "Confirme explicitement cette action dans IKAR.")
                    } else {
                        when (actionId) {
                            "device_status" -> respond(result, deviceInfo())
                            "protection_status" -> respond(result, mapOf(
                                "settings" to protectionSettings(),
                                "firewall" to firewallStatus(),
                                "capabilities" to securityCapabilities()
                            ))
                            "open_app" -> {
                                val appName = parameters["app_name"]?.toString()?.trim().orEmpty()
                                if (appName.isBlank() || appName.length > 80) {
                                    fail(result, "INVALID_APP_NAME", "Nom d'application invalide.")
                                } else {
                                    val match = packageManager.getInstalledApplications(0).firstOrNull { info ->
                                        info.loadLabel(packageManager).toString().equals(appName, ignoreCase = true)
                                    }
                                    val launch = match?.let { packageManager.getLaunchIntentForPackage(it.packageName) }
                                    if (launch == null) fail(result, "APP_NOT_FOUND", "Application introuvable ou non ouvrable : $appName")
                                    else {
                                        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                        startActivity(launch)
                                        respond(result, mapOf("executed" to true, "action" to "open_app", "appName" to appName))
                                    }
                                }
                            }
                        }
                    }
                }
                "getStartupDiagnostics" -> {
                    val prefs = getSharedPreferences("ikar_startup_diagnostics", MODE_PRIVATE)
                    respond(result, mapOf(
                        "lastSuccessfulStep" to (prefs.getString("last_successful_step", "") ?: ""),
                        "lastSuccessAt" to prefs.getLong("last_success_at", 0L),
                        "lastFailedStep" to (prefs.getString("last_failed_step", "") ?: ""),
                        "lastFailureType" to (prefs.getString("last_failure_type", "") ?: ""),
                        "lastFailureMessage" to (prefs.getString("last_failure_message", "") ?: ""),
                        "lastFailureAt" to prefs.getLong("last_failure_at", 0L),
                        "failureCount" to prefs.getInt("failure_count", 0),
                        "lastBootFailedStep" to (prefs.getString("last_boot_failed_step", "") ?: ""),
                        "lastBootFailureType" to (prefs.getString("last_boot_failure_type", "") ?: ""),
                        "lastBootFailureMessage" to (prefs.getString("last_boot_failure_message", "") ?: ""),
                        "lastBootFailureAt" to prefs.getLong("last_boot_failure_at", 0L),
                        "bootFailureCount" to prefs.getInt("boot_failure_count", 0),
                        "recentEvents" to runCatching {
                            val events = JSONArray(prefs.getString("recent_events", "[]") ?: "[]")
                            (0 until events.length()).mapNotNull { index ->
                                events.optJSONObject(index)?.let { event ->
                                    mapOf(
                                        "step" to event.optString("step"),
                                        "success" to event.optBoolean("success"),
                                        "at" to event.optLong("at"),
                                        "errorType" to event.optString("errorType"),
                                        "message" to event.optString("message")
                                    )
                                }
                            }
                        }.getOrDefault(emptyList<Map<String, Any>>())
                    ))
                }
                "getSecurityCapabilities" -> respond(result, securityCapabilities())
                "getYaraDatabaseStatus" -> respond(result, YaraForgeRulesStatus.diagnostic(this))
                "getThreatIntelStatus" -> io.execute {
                    try {
                        val payload = mapOf(
                            "malwareBazaarCount" to MalwareBazaarIntelStore.count(this),
                            "malwareBazaarLastSync" to MalwareBazaarIntelStore.lastSuccessfulSync(this),
                            "malwareBazaarStatus" to MalwareBazaarIntelStore.status(this),
                            "malwareBazaarKeyConfigured" to MalwareBazaarStore.hasAuthKey(this),
                            "urlhausUrlCount" to ThreatIntelStore.indicatorCount(this),
                            "urlhausHashCount" to ThreatIntelStore.hashCount(this),
                            "urlhausLastSync" to ThreatIntelStore.lastUpdatedAt(this),
                            "urlhausStatus" to ThreatIntelStore.updateStatus(this),
                            "urlhausKeyConfigured" to ThreatIntelStore.hasAuthKey(this),
                            "threatFoxCount" to ThreatFoxStore.count(this),
                            "threatFoxActiveCount" to ThreatFoxStore.activeCount(this),
                            "threatFoxLastSync" to ThreatFoxStore.lastSync(this),
                            "threatFoxStatus" to ThreatFoxStore.status(this),
                            "threatFoxKeyConfigured" to ThreatFoxStore.hasKey(this)
                        )
                        mainHandler.post { respond(result, payload) }
                    } catch (error: Exception) {
                        mainHandler.post { fail(result, "THREAT_INTEL_STATUS_FAILED", error.localizedMessage ?: "État des bases indisponible.") }
                    }
                }
                "saveMalwareBazaarAuthKey" -> {
                    val key = call.argument<String>("key")?.trim().orEmpty()
                    if (key.length < 16) {
                        fail(result, "INVALID_MALWAREBAZAAR_KEY", "Auth-Key MalwareBazaar trop courte (minimum 16 caractères).")
                    } else {
                        try {
                            MalwareBazaarStore.saveAuthKey(this, key)
                            check(MalwareBazaarStore.hasAuthKey(this) && MalwareBazaarStore.readAuthKey(this) == key) {
                                "La clé a été écrite mais sa relecture chiffrée a échoué."
                            }
                            var scheduleWarning: String? = null
                            try {
                                MalwareBazaarSyncScheduler.enable(this)
                                MalwareBazaarSyncScheduler.updateNow(this)
                            } catch (scheduleError: Exception) {
                                scheduleWarning = "Clé enregistrée, mais planification impossible : ${scheduleError.javaClass.simpleName}."
                            }
                            respond(result, mapOf(
                                "saved" to true,
                                "verified" to true,
                                "scheduled" to (scheduleWarning == null),
                                "message" to (scheduleWarning ?: "Clé MalwareBazaar enregistrée et vérifiée dans Android Keystore ; synchronisation programmée.")
                            ))
                        } catch (error: Exception) {
                            Log.e("IKAR", "MalwareBazaar Auth-Key save failed", error)
                            fail(result, "MALWAREBAZAAR_KEY_SAVE_FAILED", "Enregistrement MalwareBazaar impossible : ${error.localizedMessage ?: error.javaClass.simpleName}. Vérifie Android Keystore et réessaie.")
                        }
                    }
                }
                "updateMalwareBazaarNow" -> {
                    MalwareBazaarSyncScheduler.updateNow(this)
                    respond(result, mapOf("scheduled" to MalwareBazaarStore.hasAuthKey(this), "message" to "Synchronisation MalwareBazaar programmée si une clé est configurée."))
                }
                "saveUrlhausAuthKey" -> {
                    val key = call.argument<String>("key")?.trim().orEmpty()
                    if (key.length < 16) {
                        fail(result, "INVALID_URLHAUS_KEY", "Auth-Key URLhaus trop courte (minimum 16 caractères).")
                    } else {
                        try {
                            ThreatIntelStore.saveAuthKey(this, key)
                            check(ThreatIntelStore.hasAuthKey(this) && ThreatIntelStore.readAuthKey(this) == key) {
                                "La clé URLhaus a été écrite mais sa relecture chiffrée a échoué."
                            }
                            var scheduleWarning: String? = null
                            try {
                                ThreatIntelScheduler.enable(this)
                                ThreatIntelScheduler.updateNow(this)
                            } catch (scheduleError: Exception) {
                                scheduleWarning = "Clé enregistrée, mais planification impossible : ${scheduleError.javaClass.simpleName}."
                            }
                            respond(result, mapOf("saved" to true, "verified" to true, "scheduled" to (scheduleWarning == null),
                                "message" to (scheduleWarning ?: "Clé URLhaus enregistrée et vérifiée dans Android Keystore ; synchronisation programmée.")))
                        } catch (error: Exception) {
                            Log.e("IKAR", "URLhaus Auth-Key save failed", error)
                            fail(result, "URLHAUS_KEY_SAVE_FAILED", "Enregistrement URLhaus impossible : ${error.localizedMessage ?: error.javaClass.simpleName}. Vérifie Android Keystore et réessaie.")
                        }
                    }
                }
                "updateUrlhausNow" -> {
                    ThreatIntelScheduler.updateNow(this)
                    respond(result, mapOf("scheduled" to ThreatIntelStore.hasAuthKey(this), "message" to "Synchronisation URLhaus programmée si une clé est configurée."))
                }
                "saveThreatFoxAuthKey" -> {
                    val key = call.argument<String>("key")?.trim().orEmpty()
                    if (key.length < 16) {
                        fail(result, "INVALID_THREATFOX_KEY", "Auth-Key ThreatFox trop courte (minimum 16 caractères).")
                    } else {
                        try {
                            ThreatFoxStore.saveKey(this, key)
                            check(ThreatFoxStore.hasKey(this) && ThreatFoxStore.readKey(this) == key) {
                                "La clé ThreatFox a été écrite mais sa relecture chiffrée a échoué."
                            }
                            var scheduleWarning: String? = null
                            try {
                                ThreatFoxScheduler.enable(this)
                                ThreatFoxScheduler.updateNow(this)
                            } catch (scheduleError: Exception) {
                                scheduleWarning = "Clé enregistrée, mais planification impossible : ${scheduleError.javaClass.simpleName}."
                            }
                            respond(result, mapOf("saved" to true, "verified" to true, "scheduled" to (scheduleWarning == null),
                                "message" to (scheduleWarning ?: "Clé ThreatFox enregistrée et vérifiée dans Android Keystore ; synchronisation programmée.")))
                        } catch (error: Exception) {
                            Log.e("IKAR", "ThreatFox Auth-Key save failed", error)
                            fail(result, "THREATFOX_KEY_SAVE_FAILED", "Enregistrement ThreatFox impossible : ${error.localizedMessage ?: error.javaClass.simpleName}. Vérifie Android Keystore et réessaie.")
                        }
                    }
                }
                "updateThreatFoxNow" -> {
                    ThreatFoxScheduler.updateNow(this)
                    respond(result, mapOf("scheduled" to ThreatFoxStore.hasKey(this), "message" to "Synchronisation ThreatFox programmée si une clé est configurée."))
                }
                "saveAbuseChAuthKey" -> {
                    val key = call.argument<String>("key")?.trim().orEmpty()
                    if (key.length < 16) {
                        fail(result, "INVALID_ABUSECH_KEY", "Clé abuse.ch trop courte (minimum 16 caractères).")
                    } else {
                        try {
                            // abuse.ch issues one Auth-Key for its community APIs. Store it
                            // separately in each encrypted module store for backwards compatibility.
                            ThreatIntelStore.saveAuthKey(this, key)
                            ThreatFoxStore.saveKey(this, key)
                            MalwareBazaarStore.saveAuthKey(this, key)
                            check(ThreatIntelStore.readAuthKey(this) == key &&
                                ThreatFoxStore.readKey(this) == key &&
                                MalwareBazaarStore.readAuthKey(this) == key) {
                                "La clé commune a été enregistrée mais sa vérification chiffrée a échoué."
                            }
                            ThreatIntelScheduler.enable(this)
                            ThreatIntelScheduler.updateNow(this)
                            ThreatFoxScheduler.enable(this)
                            ThreatFoxScheduler.updateNow(this)
                            MalwareBazaarSyncScheduler.enable(this)
                            MalwareBazaarSyncScheduler.updateNow(this)
                            respond(result, mapOf(
                                "saved" to true,
                                "verified" to true,
                                "scheduled" to true,
                                "message" to "Clé abuse.ch commune enregistrée et vérifiée. Les synchronisations URLhaus, ThreatFox et MalwareBazaar sont programmées."
                            ))
                        } catch (error: Exception) {
                            Log.e("IKAR", "abuse.ch shared Auth-Key save failed", error)
                            fail(result, "ABUSECH_KEY_SAVE_FAILED",
                                "Enregistrement de la clé commune impossible : ${error.localizedMessage ?: error.javaClass.simpleName}.")
                        }
                    }
                }
                "updateAllThreatDatabasesNow" -> {
                    YaraForgeRulesScheduler.updateNow(this)
                    respond(result, mapOf(
                        "scheduled" to true,
                        "yaraScheduled" to true,
                        "message" to "La mise à jour de YARA Forge Full a été mise en file d'attente. Les flux Abuse.ch retirés ne sont plus sollicités."
                    ))
                }
                "updateYaraDatabaseNow" -> {
                    YaraForgeRulesScheduler.updateNow(this)
                    respond(result, mapOf("scheduled" to true, "message" to "Mise à jour YARA Forge Full mise en file d'attente."))
                }
                "getFirewallStatus" -> respond(result, firewallStatus())
                "scanInstalledAppsNow" -> {
                    InstalledAppScanScheduler.scanAllNow(this)
                    respond(result, mapOf("scheduled" to true, "message" to "Analyse des applications installées mise en file d'attente."))
                }
                "getInstalledAppScanStatus" -> respond(result, installedAppScanStatus())
                "getFirewallRules" -> respond(result, mapOf("rules" to firewallRulesPayload()))
                "getFirewallApps" -> respond(result, mapOf("apps" to firewallAppsPayload()))
                "saveFirewallRule" -> {
                    val payload = call.argument<Map<String, Any?>>("rule")
                    if (payload == null) {
                        fail(result, "INVALID_FIREWALL_RULE", "Règle de pare-feu manquante.")
                    } else {
                        val rule = parseUserFirewallRule(payload)
                        IkarFirewallRuleStore.upsert(this, rule)
                        HevSocks5TunnelBridge.updatePolicyRules(IkarFirewallRuleStore.load(this))
                        respond(result, mapOf("rules" to firewallRulesPayload()))
                    }
                }
                "removeFirewallRule" -> {
                    val id = call.argument<String>("id")?.trim().orEmpty()
                    if (id.isBlank()) {
                        fail(result, "INVALID_FIREWALL_RULE_ID", "Identifiant de règle manquant.")
                    } else {
                        IkarFirewallRuleStore.remove(this, id)
                        HevSocks5TunnelBridge.updatePolicyRules(IkarFirewallRuleStore.load(this))
                        respond(result, mapOf("rules" to firewallRulesPayload()))
                    }
                }
                "getFirewallDashboard" -> io.execute {
                    try {
                        val payload = firewallDashboard()
                        mainHandler.post { respond(result, payload) }
                    } catch (error: Exception) {
                        mainHandler.post {
                            fail(result, "FIREWALL_DASHBOARD_FAILED", error.localizedMessage ?: "Tableau de bord indisponible.")
                        }
                    }
                }
                "getSecurityHistory" -> io.execute {
                    try {
                        val payload = securityHistory()
                        mainHandler.post { respond(result, payload) }
                    } catch (error: Exception) {
                        mainHandler.post {
                            fail(result, "SECURITY_HISTORY_FAILED", error.localizedMessage ?: "Historique de sécurité indisponible.")
                        }
                    }
                }
                "getDownloadMonitoringStatus" -> respond(result, downloadMonitoringStatus())
                "getStorageAccessStatus" -> respond(result, storageAccessStatus())
                "diagnoseStorageAccess" -> io.execute {
                    val report = diagnoseStorageAccess()
                    mainHandler.post { respond(result, report) }
                }
                "requestAllFilesAccess" -> respond(result, requestAllFilesAccess())
                "chooseDownloadFolder" -> {
                    val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
                    }
                    startActivityForResult(intent, downloadFolderRequestCode)
                    respond(result, mapOf("pickerOpened" to true))
                }
                "scanSelectedFile" -> {
                    ensureNoPendingAction(result) ?: run {
                        pendingActionResult = result
                        startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                            addCategory(Intent.CATEGORY_OPENABLE)
                            type = "*/*"
                            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        }, scanFileRequestCode)
                    }
                }
                "backupSelectedFile" -> {
                    ensureNoPendingAction(result) ?: run {
                        pendingActionResult = result
                        startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                            addCategory(Intent.CATEGORY_OPENABLE)
                            type = "*/*"
                            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
                        }, backupFileRequestCode)
                    }
                }
                "listQuarantine" -> respond(result, mapOf("items" to listQuarantine()))
                "deleteQuarantineBackup" -> {
                    val id = call.argument<String>("id")
                    if (id.isNullOrBlank()) {
                        fail(result, "INVALID_BACKUP_ID", "Identifiant de sauvegarde manquant.")
                    } else {
                        runCatching { RansomwareRecoveryVault.delete(this, id) }
                            .onSuccess { deleted ->
                                if (deleted) respond(result, mapOf("deleted" to true))
                                else fail(result, "BACKUP_NOT_FOUND", "Copie de récupération introuvable.")
                            }
                            .onFailure { error ->
                                fail(result, "DELETE_BACKUP_FAILED", error.localizedMessage ?: "Suppression impossible.")
                            }
                    }
                }
                "restoreBackup" -> {
                    val id = call.argument<String>("id")
                    if (id.isNullOrBlank()) {
                        fail(result, "INVALID_BACKUP_ID", "Identifiant de sauvegarde manquant.")
                    } else {
                        ensureNoPendingAction(result) ?: run {
                            pendingBackupId = id
                            pendingActionResult = result
                            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
                                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION or Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
                            }, restoreFolderRequestCode)
                        }
                    }
                }
                "startFirewall" -> startFirewall(result)
                "stopFirewall" -> {
                    stopService(Intent(this, IkarDnsFirewallService::class.java))
                    mainHandler.postDelayed({ respond(result, firewallStatus()) }, 350)
                }
                "openSafeBrowser" -> {
                    startActivity(Intent(this, com.ikar.assistant.security.IkarSafeBrowserActivity::class.java))
                    respond(result, mapOf("opened" to true))
                }
                "getNotificationAccessStatus" -> respond(result, mapOf("enabled" to isNotificationListenerEnabled()))
                "getNotificationMonitorStatus" -> respond(result, notificationMonitorStatus())
                "setNotificationReadAloud" -> {
                    val enabled = call.argument<Boolean>("enabled") ?: false
                    getSharedPreferences("ikar_notification_privacy", MODE_PRIVATE).edit()
                        .putBoolean("read_notifications_aloud", enabled)
                        .apply()
                    respond(result, notificationMonitorStatus())
                }
                "clearNotificationMonitorHistory" -> {
                    getSharedPreferences("ikar_notification_privacy", MODE_PRIVATE).edit()
                        .putString("history_json", "[]")
                        .putInt("notifications_seen", 0)
                        .putInt("notifications_removed", 0)
                        .putInt("sensitive_count", 0)
                        .apply()
                    respond(result, notificationMonitorStatus())
                }
                "getRuntimeAccessStatus" -> respond(result, runtimeAccessStatus())
                "openBatteryOptimizationSettings" -> {
                    startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
                    respond(result, mapOf("opened" to true))
                }
                "getUsageAccessStatus" -> respond(result, mapOf("enabled" to AppNetworkUsageMonitor.hasUsageAccess(this)))
                "openNotificationAccessSettings" -> {
                    startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                    respond(result, mapOf("opened" to true))
                }
                "requestPostNotificationsPermission" -> {
                    if (Build.VERSION.SDK_INT >= 33 &&
                        checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED
                    ) {
                        requestPermissions(
                            arrayOf(android.Manifest.permission.POST_NOTIFICATIONS),
                            notificationPermissionRequestCode
                        )
                        respond(result, mapOf("requested" to true, "granted" to false))
                    } else {
                        respond(result, mapOf("requested" to false, "granted" to true))
                    }
                }
                "openUsageAccessSettings" -> {
                    startActivity(AppNetworkUsageMonitor.usageSettingsIntent())
                    respond(result, mapOf("opened" to true))
                }
                else -> result.notImplemented()
            }
        } catch (error: Exception) {
            fail(result, error.javaClass.simpleName.ifBlank { "NATIVE_ERROR" },
                error.localizedMessage ?: "Erreur Android inconnue")
        }
    }

    private companion object {
        const val AI_CHAT_ENDPOINT = "https://ikar-cloudflare-worker-v4gl.vercel.app/api/v1/chat"
        const val AI_HEALTH_ENDPOINT = "https://ikar-cloudflare-worker-v4gl.vercel.app/api/health"
        const val AI_PREFS = "ikar_ai_connection"
        const val AI_TOKEN_KEY = "encrypted_api_token"
        const val FIREBASE_REFRESH_TOKEN_KEY = "encrypted_firebase_refresh_token"
        const val AI_PROVIDER_KEY = "selected_provider"
        const val AI_KEY_ALIAS = "ikar_ai_api_token_v1"
        const val FIREBASE_SIGNUP_ENDPOINT = "https://identitytoolkit.googleapis.com/v1/accounts:signUp"
        const val FIREBASE_REFRESH_ENDPOINT = "https://securetoken.googleapis.com/v1/token"
    }

    private fun aiSecretKey(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (keyStore.getKey(AI_KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                AI_KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            ).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build()
        )
        return generator.generateKey()
    }

    private fun saveAiApiToken(token: String) {
        require(token.length in 16..512) { "Longueur du jeton API invalide." }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, aiSecretKey())
        val encrypted = cipher.doFinal(token.toByteArray(Charsets.UTF_8))
        val payload = cipher.iv + encrypted
        getSharedPreferences(AI_PREFS, MODE_PRIVATE).edit()
            .putString(AI_TOKEN_KEY, Base64.encodeToString(payload, Base64.NO_WRAP))
            .apply()
    }

    private fun readAiApiToken(): String? {
        val encoded = getSharedPreferences(AI_PREFS, MODE_PRIVATE).getString(AI_TOKEN_KEY, null) ?: return null
        return runCatching {
            val payload = Base64.decode(encoded, Base64.NO_WRAP)
            require(payload.size > 12)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, aiSecretKey(), GCMParameterSpec(128, payload.copyOfRange(0, 12)))
            String(cipher.doFinal(payload.copyOfRange(12, payload.size)), Charsets.UTF_8)
        }.getOrNull()
    }

    private fun hasFirebaseAuthConfig(): Boolean = BuildConfig.FIREBASE_WEB_API_KEY.isNotBlank()

    private fun encryptAiSecret(value: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, aiSecretKey())
        val encrypted = cipher.doFinal(value.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(cipher.iv + encrypted, Base64.NO_WRAP)
    }

    private fun decryptAiSecret(encoded: String): String {
        val payload = Base64.decode(encoded, Base64.NO_WRAP)
        require(payload.size > 12) { "Donnée chiffrée invalide." }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, aiSecretKey(), GCMParameterSpec(128, payload.copyOfRange(0, 12)))
        return String(cipher.doFinal(payload.copyOfRange(12, payload.size)), Charsets.UTF_8)
    }

    private fun saveFirebaseRefreshToken(token: String) {
        require(token.isNotBlank()) { "Firebase n'a pas fourni de jeton de renouvellement." }
        getSharedPreferences(AI_PREFS, MODE_PRIVATE).edit()
            .putString(FIREBASE_REFRESH_TOKEN_KEY, encryptAiSecret(token))
            .apply()
    }

    private fun readFirebaseRefreshToken(): String? {
        val encoded = getSharedPreferences(AI_PREFS, MODE_PRIVATE)
            .getString(FIREBASE_REFRESH_TOKEN_KEY, null) ?: return null
        return runCatching { decryptAiSecret(encoded) }.getOrNull()
    }

    private fun firebaseRequest(url: String, body: ByteArray, contentType: String): JSONObject {
        val connection = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 15000
            readTimeout = 15000
            doOutput = true
            setRequestProperty("Content-Type", contentType)
            setRequestProperty("Accept", "application/json")
        }
        try {
            connection.outputStream.use { it.write(body) }
            val status = connection.responseCode
            val stream = if (status in 200..299) connection.inputStream else connection.errorStream
            val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            val json = runCatching { JSONObject(text) }.getOrElse { JSONObject() }
            if (status !in 200..299) {
                val detail = json.optJSONObject("error")?.optString("message").orEmpty()
                val hint = when {
                    detail.contains("OPERATION_NOT_ALLOWED", ignoreCase = true) ->
                        "Active la méthode de connexion Anonyme dans Firebase Authentication > Méthode de connexion."
                    detail.contains("API_KEY_INVALID", ignoreCase = true) ->
                        "La clé Web Firebase configurée dans la compilation est invalide."
                    else -> detail.ifBlank { "HTTP $status" }
                }
                throw IllegalStateException("Authentification Firebase : $hint")
            }
            return json
        } catch (error: java.net.SocketTimeoutException) {
            throw IllegalStateException("Délai dépassé pendant l'authentification Firebase.")
        } catch (error: java.net.UnknownHostException) {
            throw IllegalStateException("Firebase est inaccessible : vérifie la connexion Internet.")
        } finally {
            connection.disconnect()
        }
    }

    private fun getFirebaseIdToken(): String {
        check(hasFirebaseAuthConfig()) {
            "La clé Web Firebase n'est pas intégrée à cette compilation. Configure FIREBASE_WEB_API_KEY dans GitHub Actions puis reconstruis l'APK."
        }
        val now = System.currentTimeMillis()
        cachedFirebaseIdToken?.takeIf { now < cachedFirebaseIdTokenExpiryMs - 60000L }?.let { return it }

        val apiKey = BuildConfig.FIREBASE_WEB_API_KEY
        val oldRefreshToken = readFirebaseRefreshToken()
        val response = if (oldRefreshToken == null) {
            firebaseRequest(
                "$FIREBASE_SIGNUP_ENDPOINT?key=$apiKey",
                JSONObject().put("returnSecureToken", true).toString().toByteArray(Charsets.UTF_8),
                "application/json; charset=utf-8"
            )
        } else {
            val form = "grant_type=refresh_token&refresh_token=" +
                java.net.URLEncoder.encode(oldRefreshToken, "UTF-8")
            try {
                firebaseRequest(
                    "$FIREBASE_REFRESH_ENDPOINT?key=$apiKey",
                    form.toByteArray(Charsets.UTF_8),
                    "application/x-www-form-urlencoded; charset=utf-8"
                )
            } catch (error: IllegalStateException) {
                val message = error.message.orEmpty()
                if (!message.contains("INVALID_REFRESH_TOKEN", true) &&
                    !message.contains("TOKEN_EXPIRED", true) &&
                    !message.contains("USER_NOT_FOUND", true)) throw error
                firebaseRequest(
                    "$FIREBASE_SIGNUP_ENDPOINT?key=$apiKey",
                    JSONObject().put("returnSecureToken", true).toString().toByteArray(Charsets.UTF_8),
                    "application/json; charset=utf-8"
                )
            }
        }

        val idToken = response.optString("idToken").ifBlank { response.optString("id_token") }
        val refreshToken = response.optString("refreshToken").ifBlank { response.optString("refresh_token") }
        val expiresIn = response.optString("expiresIn").ifBlank { response.optString("expires_in") }
            .toLongOrNull() ?: 3600L
        check(idToken.isNotBlank() && refreshToken.isNotBlank()) {
            "Firebase n'a pas retourné les jetons attendus."
        }
        saveFirebaseRefreshToken(refreshToken)
        cachedFirebaseIdToken = idToken
        cachedFirebaseIdTokenExpiryMs = System.currentTimeMillis() + expiresIn * 1000L
        return idToken
    }

    private fun checkAiProviderHealth(provider: String): Map<String, Any> {
        val connection = (URL(AI_HEALTH_ENDPOINT).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 10000
            readTimeout = 10000
            setRequestProperty("Accept", "application/json")
        }
        try {
            val status = connection.responseCode
            val stream = if (status in 200..299) connection.inputStream else connection.errorStream
            val body = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            if (status !in 200..299) throw IllegalStateException("Vercel /api/health : HTTP $status. ${body.take(350)}")
            val json = JSONObject(body)
            val providerInfo = json.optJSONObject("providers")?.optJSONObject(provider)
                ?: throw IllegalStateException("Vercel répond, mais le fournisseur '$provider' est absent de /api/health.")
            if (!providerInfo.optBoolean("configured", false)) {
                throw IllegalStateException("Vercel répond, mais la clé serveur du fournisseur '$provider' n'est pas configurée.")
            }
            return mapOf("status" to json.optString("status", "online"),
                "model" to providerInfo.optString("model", "modèle non déclaré"))
        } catch (error: java.net.SocketTimeoutException) {
            throw IllegalStateException("Délai dépassé pendant la vérification de Vercel (/api/health).")
        } catch (error: java.net.UnknownHostException) {
            throw IllegalStateException("Nom de domaine Vercel introuvable. Vérifie Internet ou le domaine configuré.")
        } finally {
            connection.disconnect()
        }
    }

    private fun requestOnlineAssistant(
        question: String,
        history: List<Map<String, Any?>>
    ): Map<String, Any> {
        val token = if (hasFirebaseAuthConfig()) {
            getFirebaseIdToken()
        } else {
            readAiApiToken()
                ?: return mapOf("answer" to OfflineChatEngine.answer(question, emptyList()), "mode" to "offline-native")
        }
        val selectedProvider = getSharedPreferences(AI_PREFS, MODE_PRIVATE)
            .getString(AI_PROVIDER_KEY, "gemini") ?: "gemini"
        val agentMode = selectedProvider == "gemini"
        val payload = JSONObject().put("message", question).put("provider", selectedProvider)
            .put("agentMode", agentMode).put("history", JSONArray().apply {
            history.takeLast(10).forEach { item ->
                val role = item["role"]?.toString()
                val content = item["content"]?.toString()
                if ((role == "user" || role == "assistant") && !content.isNullOrBlank()) {
                    put(JSONObject().put("role", role).put("content", content.take(2000)))
                }
            }
        })
        val connection = (URL(AI_CHAT_ENDPOINT).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 12000
            readTimeout = 60000
            doOutput = true
            setRequestProperty("Authorization", "Bearer $token")
            setRequestProperty("Content-Type", "application/json; charset=utf-8")
            setRequestProperty("Accept", "application/json")
        }
        try {
            connection.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }
            val status = connection.responseCode
            val stream = if (status in 200..299) connection.inputStream else connection.errorStream
            val responseText = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            val response = runCatching { JSONObject(responseText) }.getOrNull()
            if (status !in 200..299) {
                val message = response?.optString("message").orEmpty().ifBlank {
                    response?.optString("error").orEmpty().ifBlank { "Erreur HTTP $status" }
                }
                throw IllegalStateException("API IKAR HTTP $status : ${message.take(450)}")
            }
            val reply = response?.optString("reply").orEmpty().trim()
            if (reply.isBlank()) throw IllegalStateException("Le serveur IA a renvoyé une réponse vide.")
            val agentPlan = response?.optJSONObject("agentPlan")
            val action = agentPlan?.optJSONObject("action")
            return buildMap<String, Any> {
                put("answer", agentPlan?.optString("message")?.takeIf { !it.isNullOrBlank() } ?: reply)
                put("mode", "online")
                put("model", response?.optString("model").orEmpty())
                if (agentPlan != null && action != null) {
                    put("agentPlan", mapOf(
                        "message" to agentPlan.optString("message"),
                        "action" to mapOf(
                            "id" to action.optString("id"),
                            "parameters" to action.optJSONObject("parameters")?.let { params ->
                                buildMap<String, Any> { params.keys().forEach { key -> put(key, params.opt(key).toString()) } }
                            }.orEmpty(),
                            "risk" to action.optString("risk"),
                            "requiresConfirmation" to action.optBoolean("requires_confirmation", true)
                        )
                    ))
                }
            }
        } finally {
            connection.disconnect()
        }
    }

    private fun installedAppScanStatus(): Map<String, Any> {
        val prefs = getSharedPreferences("ikar_installed_app_scan", MODE_PRIVATE)
        return mapOf(
            "lastScanAt" to prefs.getLong("last_scan_at", 0L),
            "packagesScanned" to prefs.getInt("last_packages_scanned", 0),
            "apkFilesScanned" to prefs.getInt("last_apk_files_scanned", 0),
            "detections" to prefs.getInt("last_detection_count", 0),
            "unscanned" to prefs.getInt("last_unscanned_count", 0),
            "partial" to prefs.getInt("last_partial_count", 0),
            "detectionDetails" to (prefs.getString("last_detections", "") ?: "").lineSequence().filter { it.isNotBlank() }.take(50).toList(),
            "unscannedDetails" to (prefs.getString("last_unscanned", "") ?: "").lineSequence().filter { it.isNotBlank() }.take(50).toList(),
            "partialDetails" to (prefs.getString("last_partial", "") ?: "").lineSequence().filter { it.isNotBlank() }.take(50).toList(),
            "scope" to (prefs.getString("last_scope", "not_started") ?: "not_started"),
            "protectionScheduled" to prefs.getBoolean("protection_scheduled", false),
            "scanFrequency" to prefs.getString("scan_frequency", "daily").orEmpty(),
            "schedule" to "Analyse périodique programmée via WorkManager; Android peut différer son exécution selon la batterie et les restrictions du fabricant."
        )
    }

    private fun firewallAppsPayload(): List<Map<String, Any>> =
        packageManager.getInstalledApplications(0)
            .map { info ->
                mapOf(
                    "uid" to info.uid,
                    "packageName" to info.packageName,
                    "label" to runCatching { info.loadLabel(packageManager).toString() }
                        .getOrDefault(info.packageName)
                )
            }
            .distinctBy { it["packageName"] }
            .sortedBy { (it["label"] as String).lowercase(java.util.Locale.ROOT) }

    private fun firewallRulesPayload(): List<Map<String, Any?>> =
        IkarFirewallRuleStore.load(this).map { rule ->
            mapOf(
                "id" to rule.id, "action" to rule.action.name, "source" to rule.source.name,
                "enabled" to rule.enabled, "appUid" to rule.appUid, "packageName" to rule.packageName,
                "domain" to rule.domain, "ipOrCidr" to rule.ipOrCidr, "protocol" to rule.protocol.name,
                "port" to rule.port, "priority" to rule.priority,
                "expiresAtEpochMillis" to rule.expiresAtEpochMillis, "reason" to rule.reason
            )
        }

    private fun parseUserFirewallRule(data: Map<String, Any?>): IkarNetworkPolicyEngine.Rule {
        val id = data["id"]?.toString()?.trim().orEmpty()
        require(id.isNotBlank() && id.length <= 96) { "Identifiant de règle invalide." }
        val action = IkarNetworkPolicyEngine.Action.valueOf(
            data["action"]?.toString()?.uppercase() ?: error("Action de règle manquante.")
        )
        val protocol = IkarNetworkPolicyEngine.Protocol.valueOf(
            data["protocol"]?.toString()?.uppercase() ?: "ANY"
        )
        val uid = (data["appUid"] as? Number)?.toInt()
        require(uid == null || uid >= 0) { "UID d'application invalide." }
        val port = (data["port"] as? Number)?.toInt()
        require(port == null || port in 1..65535) { "Port de destination invalide." }
        val packageName = data["packageName"]?.toString()?.trim()?.takeIf { it.isNotBlank() }
        val domain = data["domain"]?.toString()?.trim()?.takeIf { it.isNotBlank() }
        val ipOrCidr = data["ipOrCidr"]?.toString()?.trim()?.takeIf { it.isNotBlank() }
        require(uid != null || packageName != null || domain != null || ipOrCidr != null || port != null) {
            "La règle doit cibler au moins une application, un domaine, une IP ou un port."
        }
        return IkarNetworkPolicyEngine.Rule(
            id = id,
            action = action,
            source = IkarNetworkPolicyEngine.Source.USER,
            enabled = data["enabled"] as? Boolean ?: true,
            appUid = uid,
            packageName = packageName,
            domain = domain,
            ipOrCidr = ipOrCidr,
            protocol = protocol,
            port = port,
            priority = ((data["priority"] as? Number)?.toInt() ?: 0).coerceIn(-1000, 1000),
            expiresAtEpochMillis = (data["expiresAtEpochMillis"] as? Number)?.toLong(),
            reason = data["reason"]?.toString()?.take(240).orEmpty().ifBlank { "Règle définie par l'utilisateur" }
        )
    }

    private fun ensureNoPendingAction(result: MethodChannel.Result): Unit? {
        if (pendingActionResult != null) {
            fail(result, "ACTION_IN_PROGRESS", "Une autre action Android est déjà en cours.")
            return Unit
        }
        return null
    }

    private fun respond(result: MethodChannel.Result, data: Any) {
        result.success(mapOf("ok" to true, "data" to data))
    }

    private fun fail(result: MethodChannel.Result, code: String, message: String) {
        result.success(mapOf("ok" to false, "error" to mapOf("code" to code, "message" to message)))
    }

    private fun completePending(data: Any) {
        pendingActionResult?.let { respond(it, data) }
        pendingActionResult = null
        pendingBackupId = null
    }

    private fun failPending(code: String, message: String) {
        pendingActionResult?.let { fail(it, code, message) }
        pendingActionResult = null
        pendingBackupId = null
    }

    private fun startFirewall(result: MethodChannel.Result) {
        val consentIntent = VpnService.prepare(this)
        if (consentIntent != null) {
            if (pendingActionResult != null) {
                fail(result, "ACTION_IN_PROGRESS", "Une autre autorisation Android est déjà en cours.")
                return
            }
            pendingActionResult = result
            startActivityForResult(consentIntent, firewallConsentRequestCode)
        } else {
            startFirewallService(result)
        }
    }

    private fun startFirewallService(result: MethodChannel.Result) {
        try {
            val intent = Intent(this, IkarDnsFirewallService::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(intent) else startService(intent)
            mainHandler.postDelayed({
            val status = firewallStatus()
            if (pendingActionResult === result) completePending(status) else respond(result, status)
        }, 900)
        } catch (error: Exception) {
            fail(result, "FIREWALL_START_FAILED", error.localizedMessage ?: "Démarrage du pare-feu impossible.")
        }
    }

    @Deprecated("Deprecated by Android, retained for the SAF result contract.")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        when (requestCode) {
            downloadFolderRequestCode -> {
                if (resultCode != RESULT_OK) return
                val resultIntent = data ?: return
                val treeUri = resultIntent.data ?: run {
                    getSharedPreferences("ikar_security_center", MODE_PRIVATE).edit()
                        .putBoolean("folder_monitoring_enabled", false)
                        .putString("last_storage_error", "Le sélecteur Android n'a retourné aucun dossier.")
                        .apply()
                    return
                }
                val readFlag = resultIntent.flags and Intent.FLAG_GRANT_READ_URI_PERMISSION
                val prefs = getSharedPreferences("ikar_security_center", MODE_PRIVATE)
                try {
                    if (readFlag == 0) throw SecurityException("Android n'a pas accordé le droit de lecture du dossier.")
                    contentResolver.takePersistableUriPermission(treeUri, readFlag)
                    val selectedFolder = androidx.documentfile.provider.DocumentFile.fromTreeUri(this, treeUri)
                    if (selectedFolder == null || !selectedFolder.exists() || !selectedFolder.canRead()) {
                        throw SecurityException("Le dossier a été autorisé, mais Android refuse sa lecture.")
                    }
                    selectedFolder.listFiles()
                    prefs.edit().putString("monitored_folder_uri", treeUri.toString())
                        .putBoolean("folder_monitoring_enabled", true).remove("last_storage_error").apply()
                    FolderAuditScheduler.enable(this)
                    FolderAuditScheduler.runNow(this)
                } catch (error: Exception) {
                    prefs.edit().putBoolean("folder_monitoring_enabled", false)
                        .putString("last_storage_error", "${error.javaClass.simpleName}: ${error.localizedMessage ?: "Autorisation SAF impossible"}".take(400)).apply()
                }
            }
            scanFileRequestCode -> {
                if (resultCode != RESULT_OK || data?.data == null) {
                    failPending("SCAN_CANCELLED", "Sélection de fichier annulée.")
                    return
                }
                val uri = data.data!!
                io.execute {
                    try {
                        val report = FileScanner.scan(this, uri, enrichOnline = false)
                        val payload = mapOf(
                            "fileName" to report.fileName,
                            "sizeBytes" to report.sizeBytes,
                            "sha256" to report.sha256,
                            "verdict" to report.verdict,
                            "indicators" to report.indicators,
                            "engines" to report.engines,
                            "isApk" to report.isApk
                        )
                        mainHandler.post { completePending(payload) }
                    } catch (error: Exception) {
                        mainHandler.post { failPending("SCAN_FAILED", error.localizedMessage ?: "Analyse impossible.") }
                    }
                }
            }
            backupFileRequestCode -> {
                if (resultCode != RESULT_OK || data?.data == null) {
                    failPending("BACKUP_CANCELLED", "Sélection du fichier annulée.")
                    return
                }
                val uri = data.data!!
                io.execute {
                    try {
                        val backup = RansomwareRecoveryVault.backup(this, uri)
                        mainHandler.post {
                            completePending(mapOf("id" to backup.id, "name" to backup.originalName,
                                "sizeBytes" to backup.sizeBytes, "storedAt" to backup.storedAt))
                        }
                    } catch (error: Exception) {
                        mainHandler.post { failPending("BACKUP_FAILED", error.localizedMessage ?: "Sauvegarde chiffrée impossible.") }
                    }
                }
            }
            restoreFolderRequestCode -> {
                if (resultCode != RESULT_OK || data?.data == null) {
                    failPending("RESTORE_CANCELLED", "Choix du dossier de restauration annulé.")
                    return
                }
                val uri = data.data!!
                val id = pendingBackupId ?: run {
                    failPending("INVALID_BACKUP_ID", "Identifiant de sauvegarde perdu.")
                    return
                }
                val flags = data.flags and (Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
                runCatching { contentResolver.takePersistableUriPermission(uri, flags) }
                io.execute {
                    try {
                        val restored = RansomwareRecoveryVault.restoreToNewDocument(this, id, uri)
                        mainHandler.post { completePending(mapOf("restoredUri" to restored.toString())) }
                    } catch (error: Exception) {
                        mainHandler.post { failPending("RESTORE_FAILED", error.localizedMessage ?: "Restauration impossible.") }
                    }
                }
            }
            firewallConsentRequestCode -> {
                val pending = pendingActionResult
                if (pending == null) return
                if (resultCode == RESULT_OK) startFirewallService(pending)
                else failPending("VPN_CONSENT_DENIED", "Autorisation VPN refusée : le pare-feu reste arrêté.")
            }
        }
    }

    private fun listQuarantine(): List<Map<String, Any>> =
        RansomwareRecoveryVault.listBackups(this).map { backup ->
            mapOf(
                "id" to backup.id,
                "name" to backup.originalName,
                "sizeBytes" to backup.sizeBytes,
                "storedBytes" to backup.sizeBytes,
                "storedAt" to backup.storedAt,
                "sha256" to backup.sha256,
                "integrity" to "Chiffré — empreinte enregistrée; vérification complète lors de la restauration"
            )
        }

    private fun downloadMonitoringStatus(): Map<String, Any> {
        val prefs = getSharedPreferences("ikar_security_center", MODE_PRIVATE)
        val rawUri = prefs.getString("monitored_folder_uri", null)
        val persisted = rawUri != null && contentResolver.persistedUriPermissions.any {
            it.uri.toString() == rawUri && it.isReadPermission
        }
        val configured = !rawUri.isNullOrBlank() && persisted
        val background = getSharedPreferences("ikar_background_file_monitor", MODE_PRIVATE)
        val allFiles = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && Environment.isExternalStorageManager()
        return mapOf(
            "enabled" to (allFiles || (configured && prefs.getBoolean("folder_monitoring_enabled", false))),
            "folderAuthorized" to configured,
            "folderPermissionPersisted" to persisted,
            "allFilesAccessGranted" to allFiles,
            "schedule" to "WorkManager — contrôle périodique dès 15 minutes minimum; Android peut retarder l'exécution.",
            "scope" to if (allFiles) "Stockage partagé accessible; les espaces privés des autres applications restent inaccessibles." else "Uniquement le dossier partagé choisi et autorisé par l’utilisateur",
            "folderUri" to (rawUri ?: ""),
            "lastAttemptAt" to background.getLong("last_attempt_at", 0L),
            "lastCompletedAt" to background.getLong("last_completed_at", 0L),
            "lastStatus" to (background.getString("last_status", "Aucune analyse en arrière-plan enregistrée.") ?: ""),
            "lastError" to (prefs.getString("last_storage_error", background.getString("last_error", "")) ?: ""),
            "lastScannedCount" to background.getInt("last_scanned_count", 0),
            "lastFlaggedCount" to background.getInt("last_flagged_count", 0),
            "lastUnscannedCount" to background.getInt("last_unscanned_count", 0),
            "lastBehaviorChanges" to background.getInt("last_behavior_changes", 0)
        )
    }

    private fun diagnoseStorageAccess(): Map<String, Any> {
        val allFiles = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && Environment.isExternalStorageManager()
        val rawUri = getSharedPreferences("ikar_security_center", MODE_PRIVATE)
            .getString("monitored_folder_uri", null)
        return try {
            if (allFiles) {
                // MANAGE_EXTERNAL_STORAGE grants direct filesystem access. A file:// URI
                // should be tested with FileInputStream, not ContentResolver, otherwise
                // the diagnostic can falsely report a read failure on a valid permission.
                val root = Environment.getExternalStorageDirectory()
                val children = root.listFiles()?.toList()
                    ?: throw java.io.IOException("Impossible de lister le stockage partagé.")
                val sample = children.firstOrNull { it.isFile && it.canRead() }
                val sampleReadable = sample?.let { file ->
                    runCatching { java.io.FileInputStream(file).use { true } }.getOrDefault(false)
                } ?: false
                mapOf(
                    // "readable" means a control file was actually opened, not merely that
                    // the root directory could be listed.
                    "readable" to (sample != null && sampleReadable),
                    "listable" to true,
                    "scope" to "stockage partagé",
                    "childrenFound" to children.size,
                    "sampleReadable" to sampleReadable,
                    "detail" to if (sample == null) {
                        "Stockage listable ; aucun fichier lisible trouvé à la racine pour le test."
                    } else if (sampleReadable) {
                        "Accès direct au stockage partagé et ouverture d'un fichier de contrôle réussis."
                    } else {
                        "Stockage listable, mais ouverture du fichier de contrôle échouée."
                    }
                )
            } else if (!rawUri.isNullOrBlank()) {
                val root = androidx.documentfile.provider.DocumentFile.fromTreeUri(this, Uri.parse(rawUri))
                    ?: throw java.io.IOException("Le dossier SAF enregistré n'est plus accessible.")
                val children = root.listFiles()
                val sample = children.firstOrNull { it.isFile }
                val sampleReadable = sample?.uri?.let { uri ->
                    runCatching {
                        contentResolver.openInputStream(uri)?.use { true } ?: false
                    }.getOrDefault(false)
                } ?: false
                mapOf(
                    // SAF listing and file reading are separate capabilities.
                    "readable" to (sample != null && sampleReadable),
                    "listable" to true,
                    "scope" to "dossier SAF choisi",
                    "childrenFound" to children.size,
                    "sampleReadable" to sampleReadable,
                    "detail" to if (sample == null) {
                        "Dossier SAF listable ; aucun fichier pour tester la lecture."
                    } else if (sampleReadable) {
                        "Lecture d'un fichier du dossier SAF réussie."
                    } else {
                        "Dossier SAF listable, mais lecture du fichier de contrôle échouée."
                    }
                )
            } else {
                mapOf(
                    "readable" to false,
                    "scope" to "aucun",
                    "childrenFound" to 0,
                    "sampleReadable" to false,
                    "detail" to "Aucun accès étendu ni dossier SAF enregistré."
                )
            }
        } catch (error: Exception) {
            mapOf(
                "readable" to false,
                "scope" to if (allFiles) "stockage partagé" else "dossier SAF choisi",
                "childrenFound" to 0,
                "sampleReadable" to false,
                "detail" to "${error.javaClass.simpleName}: ${error.localizedMessage ?: "Accès refusé"}".take(400)
            )
        }
    }

    private fun storageAccessStatus(): Map<String, Any> {
        val granted = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && Environment.isExternalStorageManager()
        val folder = downloadMonitoringStatus()
        return mapOf(
            "allFilesAccessGranted" to granted,
            "selectedFolderAuthorized" to (folder["folderAuthorized"] as Boolean),
            "selectedFolderMonitoringEnabled" to (folder["enabled"] as Boolean),
            "permissionName" to "Accès spécial aux fichiers (facultatif) et autorisation SAF du dossier choisi",
            "recommendedMode" to "Sélection SAF du dossier Téléchargements : accès limité, persistant et révocable",
            "scope" to "Stockage partagé autorisé par Android ; aucun accès aux données privées des autres applications.",
            "limitations" to listOf(
                "L’accès spécial ne donne pas accès aux données privées des autres applications.",
                "Android restreint notamment certains contenus de Android/data et Android/obb.",
                "L’analyse est post-téléchargement et limitée aux fichiers que le système autorise à lire.",
                "L’accès complet au stockage n’est pas nécessaire si le dossier Téléchargements a été autorisé via SAF."
            )
        )
    }

    private fun notificationMonitorStatus(): Map<String, Any> {
        val prefs = getSharedPreferences("ikar_notification_privacy", MODE_PRIVATE)
        val history = runCatching {
            val array = JSONArray(prefs.getString("history_json", "[]") ?: "[]")
            (0 until array.length()).mapNotNull { index ->
                val item = array.optJSONObject(index) ?: return@mapNotNull null
                mapOf(
                    "timestamp" to item.optLong("timestamp"),
                    "packageName" to item.optString("packageName"),
                    "appLabel" to item.optString("appLabel"),
                    "classification" to item.optString("classification"),
                    "eventType" to item.optString("eventType")
                )
            }
        }.getOrDefault(emptyList())
        return mapOf(
            "accessEnabled" to isNotificationListenerEnabled(),
            "readNotificationsAloud" to prefs.getBoolean("read_notifications_aloud", false),
            "listenerConnected" to prefs.getBoolean("listener_connected", false),
            "notificationsSeen" to prefs.getInt("notifications_seen", 0),
            "notificationsRemoved" to prefs.getInt("notifications_removed", 0),
            "sensitiveCount" to prefs.getInt("sensitive_count", 0),
            "activeNotifications" to prefs.getInt("active_notifications", 0),
            "lastSeenAt" to prefs.getLong("last_seen_at", 0L),
            "lastSourcePackage" to (prefs.getString("last_source_package", "") ?: ""),
            "lastCategory" to (prefs.getString("last_category", "") ?: ""),
            "history" to history.reversed(),
            "historyLimit" to 150,
            "privacy" to "Historique local : application, date et catégorie uniquement. Le texte, les codes OTP et le contenu des notifications ne sont pas conservés ni envoyés."
        )
    }

    private fun runtimeAccessStatus(): Map<String, Any> {
        val power = getSystemService(POWER_SERVICE) as android.os.PowerManager
        val folder = downloadMonitoringStatus()
        return mapOf(
            "androidSdk" to Build.VERSION.SDK_INT,
            "batteryOptimizationExempt" to if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M)
                power.isIgnoringBatteryOptimizations(packageName) else true,
            "powerSaveMode" to power.isPowerSaveMode,
            "notificationListenerEnabled" to isNotificationListenerEnabled(),
            "postNotificationsGranted" to if (Build.VERSION.SDK_INT >= 33)
                checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) == android.content.pm.PackageManager.PERMISSION_GRANTED
                else true,
            "selectedFolderAuthorized" to (folder["folderAuthorized"] as Boolean),
            "allFilesAccessGranted" to (storageAccessStatus()["allFilesAccessGranted"] as Boolean),
            "backgroundPolicy" to "Tâches différées WorkManager ; aucun service permanent forcé depuis l’arrière-plan."
        )
    }

    private fun requestAllFilesAccess(): Map<String, Any> {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && !Environment.isExternalStorageManager()) {
            startActivity(Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:$packageName")))
            return mapOf("settingsOpened" to true)
        }
        return mapOf("settingsOpened" to false, "alreadyGranted" to true)
    }

    private fun deviceInfo(): Map<String, Any> {
        val info = packageManager.getPackageInfo(packageName, 0)
        val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) info.longVersionCode else {
            @Suppress("DEPRECATION") info.versionCode.toLong()
        }
        return mapOf("androidSdk" to Build.VERSION.SDK_INT, "supportedAbis" to Build.SUPPORTED_ABIS.toList(),
            "appVersion" to (info.versionName ?: "inconnue"), "versionCode" to code, "packageName" to packageName)
    }

    private fun securityCapabilities(): Map<String, Any> {
        val available = NativeYaraEngine.isAvailable()
        val rules = if (available) runCatching {
            NativeYaraEngine.rulesDirectory(this).walkTopDown().count {
                it.isFile && (it.extension.equals("yar", true) || it.extension.equals("yara", true))
            }
        }.getOrDefault(0) else 0
        return mapOf("yaraNativeAvailable" to available, "yaraRuleFiles" to rules,
            "notificationListenerEnabled" to isNotificationListenerEnabled(),
            "usageAccessGranted" to AppNetworkUsageMonitor.hasUsageAccess(this),
            "vpnConsentGranted" to (VpnService.prepare(this) == null),
            "antivirusScheduled" to getSharedPreferences("ikar_installed_app_scan", MODE_PRIVATE)
                .getBoolean("protection_scheduled", false),
            "antivirusScanFrequency" to getSharedPreferences("ikar_installed_app_scan", MODE_PRIVATE)
                .getString("scan_frequency", "daily").orEmpty())
    }

    /**
     * Combines native original-flow observations with Android per-UID usage counters.
     * Byte totals are device-wide UID accounting, not per-remote-flow byte counts.
     */
    private fun firewallDashboard(): Map<String, Any> {
        val telemetry = FirewallTelemetryStore.snapshot()
        val usageGranted = AppNetworkUsageMonitor.hasUsageAccess(this)
        val usage = if (usageGranted) {
            runCatching { AppNetworkUsageMonitor.queryRecentUsage(this, days = 1) }.getOrDefault(emptyList())
        } else emptyList()
        return mapOf(
            "status" to firewallStatus(),
            "observedApplications" to (telemetry["observedApplications"] ?: emptyList<Any>()),
            "evaluatedFlowCount" to (telemetry["evaluatedFlowCount"] ?: 0),
            "unknownOwnerFlowCount" to (telemetry["unknownOwnerFlowCount"] ?: 0),
            "uidAttributionCoveragePercent" to (telemetry["uidAttributionCoveragePercent"] ?: 0),
            "destinationIps" to (telemetry["destinationIps"] ?: emptyList<Any>()),
            "destinationPorts" to (telemetry["destinationPorts"] ?: emptyList<Any>()),
            "knownDomains" to (telemetry["knownDomains"] ?: emptyList<Any>()),
            "encryptedDnsFlows" to (telemetry["encryptedDnsFlows"] ?: emptyList<Any>()),
            "allowedFlowCount" to (telemetry["allowedFlowCount"] ?: 0),
            "loggedOnlyFlowCount" to (telemetry["loggedOnlyFlowCount"] ?: 0),
            "blockedFlowCount" to (telemetry["blockedFlowCount"] ?: 0),
            "blockedReasons" to (telemetry["blockedReasons"] ?: emptyList<Any>()),
            "history" to (telemetry["history"] ?: emptyList<Any>()),
            "usageStatsAvailable" to usageGranted,
            "usagePeriod" to "24 dernières heures — statistiques Android par UID",
            "receivedBytes" to usage.sumOf { it.receivedBytes },
            "sentBytes" to usage.sumOf { it.sentBytes },
            "appUsage" to usage.take(20).map { item ->
                mapOf(
                    "uid" to item.uid,
                    "appName" to item.appName,
                    "packages" to item.packages,
                    "receivedBytes" to item.receivedBytes,
                    "sentBytes" to item.sentBytes
                )
            },
            "flowHistoryLimit" to 300,
            "recentAppWindowMinutes" to 5,
            "policyGateInstalled" to HevNativeFlowCallback.isPolicyGateInstalled(),
            "hevTunnelRunning" to HevSocks5TunnelBridge.isRunning()
        )
    }

    private fun securityHistory(): Map<String, Any> {
        val items = mutableListOf<Map<String, Any>>()
        fun add(type: String, timestamp: Long, title: String, detail: String, sha256: String? = null) {
            if (timestamp <= 0L) return
            val item = mutableMapOf<String, Any>(
                "type" to type,
                "timestamp" to timestamp,
                "title" to title.take(180),
                "detail" to detail.take(500)
            )
            if (!sha256.isNullOrBlank()) item["sha256"] = sha256
            items += item
        }

        AntivirusScanHistory.list(this).forEach { entry ->
            add("antivirus", entry.time, entry.name, "${entry.verdict} · Moteurs : ${entry.engines}", entry.sha256)
        }
        val flowHistory = FirewallTelemetryStore.snapshot()["history"] as? List<*> ?: emptyList<Any>()
        flowHistory.forEach { raw ->
            val event = raw as? Map<*, *> ?: return@forEach
            val timestamp = (event["timestamp"] as? Number)?.toLong() ?: 0L
            val app = event["app"]?.toString().orEmpty().ifBlank { "Application non identifiée" }
            val decision = event["decision"]?.toString().orEmpty()
            val protocol = event["protocol"]?.toString().orEmpty()
            val destination = "${event["destinationAddress"] ?: "IP inconnue"}:${event["destinationPort"] ?: "?"}"
            val domain = event["destinationHost"]?.toString().orEmpty()
            val reason = event["reason"]?.toString().orEmpty()
            add("firewall", timestamp, "$app · $decision", "$protocol · $destination · ${domain.ifBlank { "Domaine inconnu" }} · $reason")
        }
        FileQuarantineStore.list(this).forEach { item ->
            add("quarantine", item.createdAt, item.name, "Copie chiffrée en quarantaine · ${item.size} octets", item.sha256)
        }
        RansomwareRecoveryVault.listBackups(this).forEach { backup ->
            add("recovery", backup.storedAt, backup.originalName, "Copie de récupération chiffrée · ${backup.sizeBytes} octets", backup.sha256)
        }

        val scanPrefs = getSharedPreferences("ikar_installed_app_scan", MODE_PRIVATE)
        val lastScan = scanPrefs.getLong("last_scan_at", 0L)
        if (lastScan > 0L) {
            val details = buildString {
                append("${scanPrefs.getInt("last_packages_scanned", 0)} applications · ")
                append("${scanPrefs.getInt("last_apk_files_scanned", 0)} APK examinés · ")
                append("${scanPrefs.getInt("last_detection_count", 0)} signalements · ")
                append("${scanPrefs.getInt("last_unscanned_count", 0)} non analysés · ")
                append("${scanPrefs.getInt("last_partial_count", 0)} analyses partielles")
            }
            add("scan_summary", lastScan, "Dernière analyse des applications installées", details)
        }

        val notificationPrefs = getSharedPreferences("ikar_notification_privacy", MODE_PRIVATE)
        runCatching {
            val events = JSONArray(notificationPrefs.getString("history_json", "[]") ?: "[]")
            for (index in 0 until events.length()) {
                val event = events.optJSONObject(index) ?: continue
                val timestamp = event.optLong("timestamp")
                val app = event.optString("appLabel").ifBlank { event.optString("packageName") }
                val category = event.optString("classification")
                val action = if (event.optString("eventType") == "removed") "retirée" else "reçue ou mise à jour"
                add("notification", timestamp, "Notification $action · $app", category)
            }
        }
        val sorted = items.sortedByDescending { it["timestamp"] as Long }.take(200)
        return mapOf("items" to sorted, "count" to sorted.size, "limit" to 200)
    }

    private fun firewallStatus(): Map<String, Any> {
        val consentGranted = VpnService.prepare(this) == null
        val prefs = getSharedPreferences("ikar_security_center", MODE_PRIVATE)
        val running = prefs.getBoolean("firewall_running", false) && HevSocks5TunnelBridge.isRunning()
        val stats = getSharedPreferences("ikar_dns_firewall_stats", MODE_PRIVATE)
        return mapOf("vpnConsentGranted" to consentGranted, "dnsFirewallRunning" to running,
            "mode" to (prefs.getString("firewall_mode", if (running) "VPN complet IPv4/IPv6 via Hev" else "Arrêté") ?: "Arrêté"),
            "lastError" to (prefs.getString("firewall_last_error", null) ?: ""),
            "policyGateInstalled" to HevNativeFlowCallback.isPolicyGateInstalled(),
            "hevTunnelRunning" to HevSocks5TunnelBridge.isRunning(),
            "lastDomain" to (stats.getString("last_domain", "") ?: ""),
            "blockedCount" to stats.getLong("blocked_count", 0L), "allowedCount" to stats.getLong("allowed_count", 0L),
            "errorCount" to stats.getLong("error_count", 0L),
            "limitations" to listOf(
                "Les domaines sont affichés uniquement lorsqu'une réponse DNS non chiffrée UDP/53 ou TCP/53 a pu être corrélée à l'adresse IP; les IP partagées restent volontairement sans domaine.",
                "DoT/DoQ sont signalés comme probables sur le port 853; DoH n'est signalé que si un nom d'hôte connu de résolveur a été corrélé sur le port 443. Le trafic HTTPS/443 ordinaire ne peut pas être distingué de DoH sans inspection TLS.",
                "Les résolutions DoH/DoT ne sont pas déchiffrées ni filtrées par nom de domaine; DNS-over-HTTPS/HTTP3 peut rester indiscernable.",
                "Le tunnel ne déchiffre pas le contenu HTTPS. Une inspection TLS facultative nécessitera un consentement explicite et ne sera pas compatible avec toutes les applications.",
                "Les statistiques de volume restent agrégées par UID Android, pas par connexion distante."
            ))
    }

    private fun isNotificationListenerEnabled(): Boolean {
        val enabled = Settings.Secure.getString(contentResolver, "enabled_notification_listeners").orEmpty()
        val expected = ComponentName(this, IkarNotificationListener::class.java)
        return enabled.split(':').any { ComponentName.unflattenFromString(it) == expected }
    }

    override fun onDestroy() {
        io.shutdown()
        super.onDestroy()
    }
}
