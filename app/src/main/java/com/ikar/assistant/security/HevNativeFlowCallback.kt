package com.ikar.assistant.security

import android.content.Context
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicReference

/**
 * Static JNI entry point used by the IKAR-patched Hev 2.20.0 library.
 *
 * Native TCP/UDP callbacks run before Hev converts the original tuple to SOCKS5.
 * Keep policy evaluation synchronous and memory-only: no Room, DNS, network, or
 * UI work is permitted from this callback.
 */
object HevNativeFlowCallback {
    data class OriginalFlow(
        val protocol: Int,
        val sourceAddress: String,
        val sourcePort: Int,
        val destinationAddress: String,
        val destinationPort: Int
    ) {
        fun toPacketTuple() = IkarFlowPolicyGate.PacketTuple(
            sourceAddress = numericAddress(sourceAddress),
            sourcePort = sourcePort,
            destinationAddress = numericAddress(destinationAddress),
            destinationPort = destinationPort,
            protocolNumber = protocol
        )

        private fun numericAddress(value: String): ByteArray {
            require(value.isNotBlank() && (':' in value || value.count { it == '.' } == 3)) {
                "Native Hev callback must provide a numeric IPv4/IPv6 address"
            }
            return InetAddress.getByName(value).address
        }
    }

    private val rulesSnapshot = AtomicReference<List<IkarNetworkPolicyEngine.Rule>>(emptyList())
    @Volatile private var evaluator: ((OriginalFlow) -> Boolean)? = null

    /**
     * JNI ABI: (protocol, source IP, source port, destination IP, destination port)
     * returns 1 to allow or 0 to block. If no policy is installed, transport is
     * preserved; any exception after installation fails closed.
     */
    @JvmStatic
    fun onNativeFlow(
        protocol: Int,
        sourceAddress: String,
        sourcePort: Int,
        destinationAddress: String,
        destinationPort: Int
    ): Int {
        val current = evaluator ?: return BLOCK
        return try {
            val flow = OriginalFlow(
                protocol,
                sourceAddress,
                sourcePort,
                destinationAddress,
                destinationPort
            )
            if (current(flow)) ALLOW else BLOCK
        } catch (_: Throwable) {
            BLOCK
        }
    }

    /**
     * Installs synchronous Android UID attribution + IKAR policy evaluation.
     * Pass an already-loaded rules snapshot; never query a database in the hook.
     */
    fun installPolicyGate(
        context: Context,
        engine: IkarNetworkPolicyEngine,
        rules: List<IkarNetworkPolicyEngine.Rule>
    ) {
        FirewallTelemetryStore.initialize(context.applicationContext)
        val resolver = AndroidFlowOwnerResolver(context.applicationContext)
        rulesSnapshot.set(rules.toList())
        val gate = IkarFlowPolicyGate(engine) { packet ->
            resolver.resolve(
                packet.sourceAddress,
                packet.sourcePort,
                packet.destinationAddress,
                packet.destinationPort,
                packet.protocolNumber
            )?.let { attribution ->
                IkarFlowPolicyGate.Owner(
                    uid = attribution.uid,
                    applications = attribution.applications.map {
                        IkarFlowPolicyGate.AppIdentity(it.packageName, it.label)
                    }
                )
            }
        }
        evaluator = { flow ->
            val evaluation = gate.evaluate(
                tuple = flow.toPacketTuple(),
                destinationHost = null,
                rules = rulesSnapshot.get()
            )
            FirewallTelemetryStore.record(
                protocol = flow.protocol,
                sourceAddress = flow.sourceAddress,
                sourcePort = flow.sourcePort,
                destinationAddress = flow.destinationAddress,
                destinationPort = flow.destinationPort,
                uid = evaluation.owner?.uid,
                appNames = evaluation.owner?.applications?.map { it.label }.orEmpty(),
                packageNames = evaluation.owner?.applications?.map { it.packageName }.orEmpty(),
                allowed = evaluation.decision.action != IkarNetworkPolicyEngine.Action.BLOCK,
                reason = evaluation.decision.reason
            )
            evaluation.decision.action != IkarNetworkPolicyEngine.Action.BLOCK
        }
    }

    /** True only after an actual in-memory policy evaluator has been installed. */
    fun isPolicyGateInstalled(): Boolean = evaluator != null

    /** Atomically replace rules without disk or network I/O on Hev's worker. */
    fun updateRules(rules: List<IkarNetworkPolicyEngine.Rule>) {
        rulesSnapshot.set(rules.toList())
    }

    /** Clear policy callback when the global tunnel is stopped. */
    fun clearPolicyGate() {
        evaluator = null
        rulesSnapshot.set(emptyList())
    }

    /** Test seam; native JNI enters through the same dispatcher. */
    internal fun setEvaluatorForTest(value: ((OriginalFlow) -> Boolean)?) {
        evaluator = value
    }

    const val ALLOW = 1
    const val BLOCK = 0
}
