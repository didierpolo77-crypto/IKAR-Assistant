package com.ikar.assistant.security

/**
 * Pure Kotlin hand-off between an original-flow metadata source, app attribution,
 * and the deterministic policy engine. A native Hev callback can call this gate
 * synchronously before forwarding a flow; it must not be called with SOCKS-rewritten
 * endpoints.
 */
class IkarFlowPolicyGate(
    private val engine: IkarNetworkPolicyEngine,
    private val ownerLookup: (PacketTuple) -> Owner?
) {
    data class PacketTuple(
        val sourceAddress: ByteArray,
        val sourcePort: Int,
        val destinationAddress: ByteArray,
        val destinationPort: Int,
        val protocolNumber: Int
    )

    data class AppIdentity(val packageName: String, val label: String)

    data class Owner(
        val uid: Int,
        /** Multiple packages may share one UID; never arbitrarily select one. */
        val applications: List<AppIdentity>
    )

    data class Evaluation(
        val owner: Owner?,
        val decision: IkarNetworkPolicyEngine.Decision
    )

    fun evaluate(
        tuple: PacketTuple,
        destinationHost: String?,
        rules: List<IkarNetworkPolicyEngine.Rule>,
        knownThreat: Boolean = false,
        nowEpochMillis: Long = System.currentTimeMillis()
    ): Evaluation {
        require(tuple.sourcePort in 1..65535) { "Invalid source port" }
        require(tuple.destinationPort in 1..65535) { "Invalid destination port" }
        require(tuple.sourceAddress.size == 4 || tuple.sourceAddress.size == 16) {
            "Invalid source IP address"
        }
        require(tuple.destinationAddress.size == 4 || tuple.destinationAddress.size == 16) {
            "Invalid destination IP address"
        }
        require(tuple.sourceAddress.size == tuple.destinationAddress.size) {
            "Mixed IP address families are not valid in one flow"
        }

        val protocol = when (tuple.protocolNumber) {
            IkarNetworkPolicyEngineProtocol.TCP -> IkarNetworkPolicyEngine.Protocol.TCP
            IkarNetworkPolicyEngineProtocol.UDP -> IkarNetworkPolicyEngine.Protocol.UDP
            else -> return Evaluation(
                owner = null,
                decision = IkarNetworkPolicyEngine.Decision(
                    IkarNetworkPolicyEngine.Action.BLOCK,
                    null,
                    IkarNetworkPolicyEngine.Source.GLOBAL,
                    "Protocole réseau non pris en charge"
                )
            )
        }

        val owner = runCatching { ownerLookup(tuple) }.getOrNull()
        val uniquePackage = owner?.applications?.singleOrNull()?.packageName
        val destinationIp = runCatching {
            java.net.InetAddress.getByAddress(tuple.destinationAddress).hostAddress
        }.getOrNull()

        val decision = engine.evaluate(
            flow = IkarNetworkPolicyEngine.Flow(
                uid = owner?.uid,
                packageName = uniquePackage,
                destinationHost = destinationHost,
                destinationIp = destinationIp,
                destinationPort = tuple.destinationPort,
                protocol = protocol
            ),
            rules = rules,
            nowEpochMillis = nowEpochMillis,
            knownThreat = knownThreat
        )
        return Evaluation(owner, decision)
    }

    object IkarNetworkPolicyEngineProtocol {
        const val TCP = 6
        const val UDP = 17
    }
}
