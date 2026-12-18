package com.ikar.assistant.security

import android.content.Context
import android.net.VpnService
import android.os.ParcelFileDescriptor
import hev.htproxy.TProxyService
import java.io.File
import java.security.SecureRandom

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
    @Volatile private var relayUsername: String? = null
    @Volatile private var relayPassword: String? = null

    /**
     * Start a loopback-only SOCKS5 relay. All outbound sockets are explicitly
     * protected from the VPN to prevent routing loops.
     */
    @Synchronized
    fun startLocalSocks5Relay(service: VpnService, onDnsQuery: ((ByteArray) -> ByteArray?)? = null): Int {
        localRelayPort?.let { return it }
        val user = "ikar"
        val secret = ByteArray(32).also { SecureRandom().nextBytes(it) }
            .joinToString("") { byte -> "%02x".format(byte.toInt() and 0xff) }
        val relay = LocalSocks5Relay(
            protectSocket = { socket -> service.protect(socket) },
            protectDatagram = { socket -> service.protect(socket) },
            username = user,
            password = secret,
            onDnsResponse = { response -> IkarDnsHostnameCache.recordDnsResponse(response) },
            onDnsQuery = onDnsQuery
        )
        return try {
            val port = relay.start()
            localRelay = relay
            localRelayPort = port
            relayUsername = user
            relayPassword = secret
            port
        } catch (error: Exception) {
            relay.close()
            relayUsername = null
            relayPassword = null
            throw error
        }
    }

    @Synchronized
    fun stopLocalSocks5Relay() {
        runCatching { localRelay?.close() }
        localRelay = null
        localRelayPort = null
        relayUsername = null
        relayPassword = null
    }

    fun createConfigFile(context: Context, socksPort: Int): File {
        require(socksPort in 1..65535) { "Port SOCKS5 invalide." }
        require(localRelayPort == socksPort) { "Le relais SOCKS5 local n'est pas démarré sur ce port." }
        val username = requireNotNull(relayUsername) { "Identifiant SOCKS5 absent." }
        val password = requireNotNull(relayPassword) { "Secret SOCKS5 absent." }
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
                  username: '$username'
                  password: '$password'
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
