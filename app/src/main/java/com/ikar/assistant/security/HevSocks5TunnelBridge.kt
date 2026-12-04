package com.ikar.assistant.security

import android.content.Context
import android.net.VpnService
import android.os.ParcelFileDescriptor
import hev.htproxy.TProxyService
import java.io.File

/**
 * Thin JNI boundary for the pinned HevSocks5Tunnel Android AAR.
 *
 * Do not call start from the DNS-only VPN service. Hev is a TUN-to-SOCKS5
 * transport and requires a functioning local SOCKS5 relay before any default
 * routes are installed. The caller must retain the ParcelFileDescriptor until
 * stop() completes.
 */
object HevSocks5TunnelBridge {
    @Volatile private var localRelay: LocalSocks5Relay? = null
    @Volatile private var localRelayPort: Int? = null

    /**
     * Start a loopback-only SOCKS5 relay. All outbound sockets are explicitly
     * protected from the VPN to prevent routing loops.
     */
    @Synchronized
    fun startLocalSocks5Relay(service: VpnService): Int {
        localRelayPort?.let { return it }
        val relay = LocalSocks5Relay(
            protectSocket = { socket -> service.protect(socket) },
            protectDatagram = { socket -> service.protect(socket) }
        )
        return try {
            val port = relay.start()
            localRelay = relay
            localRelayPort = port
            port
        } catch (error: Exception) {
            relay.close()
            throw error
        }
    }

    @Synchronized
    fun stopLocalSocks5Relay() {
        runCatching { localRelay?.close() }
        localRelay = null
        localRelayPort = null
    }

    fun createConfigFile(context: Context, socksPort: Int): File {
        require(socksPort in 1..65535) { "Port SOCKS5 invalide." }
        val directory = File(context.filesDir, "hev").apply {
            check(isDirectory || mkdirs()) { "Impossible de créer le dossier de configuration Hev." }
        }
        return File(directory, "hev.yml").apply {
            writeText(
                """
                tunnel:
                  name: tun0
                  mtu: 1500
                  multi-queue: false
                  ipv4: '198.18.0.1'
                  ipv6: 'fc00::1'
                  icmp: 'off'
                socks5:
                  address: '127.0.0.1'
                  port: $socksPort
                  udp: 'udp'
                misc:
                  log-level: 'warn'
                  connect-timeout: 10000
                  tcp-read-write-timeout: 120000
                  udp-read-write-timeout: 60000
                """.trimIndent() + "\n"
            )
        }
    }
    /** Install the synchronous per-flow policy callback before starting Hev. */
    fun installPolicyGate(
        context: Context,
        engine: IkarNetworkPolicyEngine,
        rules: List<IkarNetworkPolicyEngine.Rule>
    ) {
        HevNativeFlowCallback.installPolicyGate(context, engine, rules)
    }

    /** Publish a new in-memory rule snapshot without blocking Hev packet tasks. */
    fun updatePolicyRules(rules: List<IkarNetworkPolicyEngine.Rule>) {
        HevNativeFlowCallback.updateRules(rules)
    }

    fun isAvailable(): Boolean = runCatching {
        // Triggers the AAR's static native library loader.
        TProxyService.TProxyIsRunning()
        true
    }.getOrDefault(false)

    fun isRunning(): Boolean = runCatching {
        TProxyService.TProxyIsRunning()
    }.getOrDefault(false)

    fun start(configFile: File, tun: ParcelFileDescriptor, localSocksRelayReady: Boolean): Boolean {
        require(HevNativeFlowCallback.isPolicyGateInstalled()) {
            "Le moteur de règles IKAR doit être installé avant le démarrage de Hev."
        }
        require(localSocksRelayReady) {
            "Le relais SOCKS5 local doit être prêt avant le démarrage de Hev."
        }
        require(configFile.isFile && configFile.canRead()) {
            "Fichier de configuration Hev introuvable ou illisible."
        }
        require(tun.fileDescriptor.valid()) { "Descripteur TUN invalide." }
        check(!isRunning()) { "HevSocks5Tunnel fonctionne déjà." }
        return TProxyService.TProxyStartService(configFile.absolutePath, tun.fd)
    }

    fun stop(): Boolean = runCatching {
        val stopped = if (!TProxyService.TProxyIsRunning()) true else TProxyService.TProxyStopService()
        if (stopped) {
            stopLocalSocks5Relay()
            HevNativeFlowCallback.clearPolicyGate()
        }
        stopped
    }.getOrDefault(false)

    fun statistics(): LongArray? = runCatching {
        TProxyService.TProxyGetStats()
    }.getOrNull()
}
