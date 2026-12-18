package com.ikar.assistant.security

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.Executors

/**
 * Unified, user-consented VPN service for the full Hev TUN -> authenticated
 * loopback SOCKS5 transport. Do not run a second VpnService for DNS filtering:
 * Android permits one active VPN per user/profile.
 *
 * The loopback SOCKS5 relay sends UDP/53 and TCP/53 messages to AdGuard DnsLibs
 * before upstream resolution. DoH/DoT/DoQ from other apps remains encrypted;
 * Hev still records app-attributed flows and marks domains that cannot be verified.
 */
class IkarDnsFirewallService : VpnService() {
    private var tunnel: ParcelFileDescriptor? = null
    private val running = AtomicBoolean(false)
    private val starting = AtomicBoolean(false)
    private val destroyed = AtomicBoolean(false)
    private val startupExecutor = Executors.newSingleThreadExecutor { task ->
        Thread(task, "ikar-firewall-startup").apply { isDaemon = true }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopSelf()
            return START_NOT_STICKY
        }
        if (running.get() || !starting.compareAndSet(false, true)) return START_NOT_STICKY

        try {
            // Android requires the foreground notification promptly. Potentially
            // slow VPN, SQLite snapshot, relay and native Hev initialization then
            // run off the service main thread so opening the firewall cannot freeze IKAR.
            createChannel()
            startForeground(NOTIFICATION_ID, notification("Préparation du pare-feu réseau"))
            startupExecutor.execute {
                try {
                    if (!destroyed.get()) startFullTunnel()
                } catch (error: Exception) {
                    handleStartupFailure(error)
                } catch (error: LinkageError) {
                    // A missing/incompatible native Hev library disables only the firewall.
                    handleStartupFailure(error)
                } finally {
                    starting.set(false)
                }
            }
        } catch (error: Exception) {
            starting.set(false)
            handleStartupFailure(error)
        } catch (error: LinkageError) {
            starting.set(false)
            handleStartupFailure(error)
        }
        return START_NOT_STICKY
    }

    private fun handleStartupFailure(error: Throwable) {
        val message = error.localizedMessage ?: error.javaClass.simpleName
        stopTunnelComponents()
        runCatching { updateRunningState(false, message) }
        // Notification delivery can itself be denied or fail on some Android
        // builds; it must never turn a handled firewall error into a crash.
        runCatching { updateNotification("Pare-feu arrêté — $message") }
        stopSelf()
    }

    @Synchronized
    private fun startFullTunnel() {
        check(!destroyed.get()) { "Le service pare-feu est en cours d’arrêt." }
        check(!running.get()) { "Le pare-feu IKAR est déjà actif." }
        check(!HevSocks5TunnelBridge.isRunning()) { "Le moteur Hev fonctionne déjà." }
        check(HevSocks5TunnelBridge.isAvailable()) { "La bibliothèque native Hev est indisponible." }

        // Initialize the real DNS filter before opening the global tunnel. A DNS
        // engine failure aborts tunnel startup rather than claiming DNS protection.
        FirewallTelemetryStore.initialize(applicationContext)
        WebReputationStore.exportAdblockFilterFile(applicationContext)
        IkarDnsProxyEngine.start(applicationContext)

        // The authenticated loopback relay must exist before the TUN is exposed.
        val relayPort = HevSocks5TunnelBridge.startLocalSocks5Relay(this) { query ->
            IkarDnsProxyEngine.processDnsMessage(query)
        }
        check(relayPort in 1..65535) { "Port du relais SOCKS5 invalide." }

        // Install the in-memory policy gate before Hev can process its first packet.
        val policyEngine = IkarNetworkPolicyEngine(defaultAction = IkarNetworkPolicyEngine.Action.ALLOW)
        HevSocks5TunnelBridge.installPolicyGate(
            applicationContext,
            policyEngine,
            IkarFirewallRuleStore.load(this)
        )

        val builder = Builder()
            .setSession("IKAR — pare-feu réseau")
            .setMtu(1500)
            .addAddress("198.18.0.1", 30)
            .addAddress("fc00::1", 126)
            .addDnsServer("198.18.0.2")
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)

        // DnsLibs must reach its encrypted upstream outside this VPN to avoid a
        // routing loop. Only IKAR's own process is excluded; all other apps stay
        // inside the global IPv4/IPv6 tunnel and retain UID-based flow attribution.
        try {
            builder.addDisallowedApplication(packageName)
        } catch (error: android.content.pm.PackageManager.NameNotFoundException) {
            error("Impossible d'exclure le paquet IKAR du tunnel DNS : ${error.message}")
        }
        val descriptor = builder.establish()
            ?: error("Android a refusé de créer l'interface VPN.")

        tunnel = descriptor
        try {
            val config = HevSocks5TunnelBridge.createConfigFile(this, relayPort)
            val started = HevSocks5TunnelBridge.start(
                configFile = config,
                tun = descriptor,
                localSocksRelayReady = true
            )
            check(started && HevSocks5TunnelBridge.isRunning()) {
                "Le moteur Hev n'a pas confirmé le démarrage du tunnel."
            }
            if (destroyed.get()) {
                stopTunnelComponents()
                return
            }
            running.set(true)
            updateRunningState(true, null)
            updateNotification("Pare-feu actif — Hev + AdGuard DNS chiffré")
        } catch (error: Exception) {
            stopTunnelComponents()
            throw error
        }
    }

    private fun stopTunnelComponents() {
        running.set(false)
        // Stop Hev before closing its TUN descriptor; bridge.stop also clears
        // the relay and native callback when the native stop succeeds.
        runCatching { HevSocks5TunnelBridge.stop() }
        runCatching { tunnel?.close() }
        tunnel = null
        runCatching { HevSocks5TunnelBridge.stopLocalSocks5Relay() }
        runCatching { HevNativeFlowCallback.clearPolicyGate() }
        runCatching { IkarDnsProxyEngine.stop() }
        runCatching { updateRunningState(false, null) }
    }

    private fun updateRunningState(active: Boolean, error: String?) {
        getSharedPreferences(PREFS, MODE_PRIVATE).edit()
            .putBoolean(KEY_RUNNING, active)
            .putBoolean(KEY_DNS_RUNNING, active && IkarDnsProxyEngine.isRunning())
            .putString(KEY_MODE, if (active) "VPN global IPv4/IPv6 — Hev + AdGuard DnsLibs DoH" else "Arrêté")
            .putString(KEY_LAST_ERROR, error)
            .apply()
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            getSystemService(NotificationManager::class.java).createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Pare-feu réseau IKAR", NotificationManager.IMPORTANCE_LOW)
            )
        }
    }

    private fun notification(message: String): Notification =
        NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("IKAR — pare-feu réseau")
            .setContentText(message)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()

    private fun updateNotification(message: String) {
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notification(message))
    }

    override fun onRevoke() {
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        destroyed.set(true)
        startupExecutor.shutdownNow()
        stopTunnelComponents()
        super.onDestroy()
    }

    companion object {
        const val ACTION_STOP = "com.ikar.assistant.security.STOP_FIREWALL"
        private const val PREFS = "ikar_security_center"
        private const val KEY_RUNNING = "firewall_running"
        private const val KEY_DNS_RUNNING = "dns_firewall_running"
        private const val KEY_MODE = "firewall_mode"
        private const val KEY_LAST_ERROR = "firewall_last_error"
        private const val CHANNEL_ID = "ikar_network_firewall"
        private const val NOTIFICATION_ID = 3621
    }
}
