package com.ikar.assistant.security

import android.content.Context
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
        if (stopped) HevNativeFlowCallback.clearPolicyGate()
        stopped
    }.getOrDefault(false)

    fun statistics(): LongArray? = runCatching {
        TProxyService.TProxyGetStats()
    }.getOrNull()
}
