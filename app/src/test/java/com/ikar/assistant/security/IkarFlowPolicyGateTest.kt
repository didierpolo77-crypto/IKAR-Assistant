package com.ikar.assistant.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class IkarFlowPolicyGateTest {
    private val engine = IkarNetworkPolicyEngine()
    private val tuple = IkarFlowPolicyGate.PacketTuple(
        sourceAddress = byteArrayOf(10, 0, 0, 2),
        sourcePort = 42000,
        destinationAddress = byteArrayOf(203.toByte(), 0, 113, 9),
        destinationPort = 443,
        protocolNumber = 6
    )

    @Test fun uidRuleIsAppliedWhenAndroidResolvesOwner() {
        val gate = IkarFlowPolicyGate(engine) {
            IkarFlowPolicyGate.Owner(10234, listOf(IkarFlowPolicyGate.AppIdentity("com.example.app", "Example")))
        }
        val rule = IkarNetworkPolicyEngine.Rule(
            id = "uid-block",
            action = IkarNetworkPolicyEngine.Action.BLOCK,
            source = IkarNetworkPolicyEngine.Source.APP_DEFAULT,
            appUid = 10234
        )
        val result = gate.evaluate(tuple, null, listOf(rule))
        assertEquals(10234, result.owner?.uid)
        assertEquals("uid-block", result.decision.ruleId)
    }

    @Test fun unknownOwnerDoesNotMatchPerAppRuleButStillEvaluatesGlobalRule() {
        val gate = IkarFlowPolicyGate(engine) { null }
        val appRule = IkarNetworkPolicyEngine.Rule(
            id = "app-block",
            action = IkarNetworkPolicyEngine.Action.BLOCK,
            source = IkarNetworkPolicyEngine.Source.APP_DEFAULT,
            appUid = 10234
        )
        val globalRule = IkarNetworkPolicyEngine.Rule(
            id = "global-block",
            action = IkarNetworkPolicyEngine.Action.BLOCK,
            source = IkarNetworkPolicyEngine.Source.GLOBAL,
            ipOrCidr = "203.0.113.0/24"
        )
        val result = gate.evaluate(tuple, null, listOf(appRule, globalRule))
        assertNull(result.owner)
        assertEquals("global-block", result.decision.ruleId)
    }

    @Test fun sharedUidDoesNotArbitrarilyChooseOnePackage() {
        val gate = IkarFlowPolicyGate(engine) {
            IkarFlowPolicyGate.Owner(
                10234,
                listOf(
                    IkarFlowPolicyGate.AppIdentity("com.example.one", "One"),
                    IkarFlowPolicyGate.AppIdentity("com.example.two", "Two")
                )
            )
        }
        val packageRule = IkarNetworkPolicyEngine.Rule(
            id = "package-block",
            action = IkarNetworkPolicyEngine.Action.BLOCK,
            source = IkarNetworkPolicyEngine.Source.APP_DEFAULT,
            packageName = "com.example.one"
        )
        val result = gate.evaluate(tuple, null, listOf(packageRule))
        assertEquals(2, result.owner?.applications?.size)
        assertEquals(IkarNetworkPolicyEngine.Action.ALLOW, result.decision.action)
    }

    @Test fun unsupportedProtocolIsRejectedBeforePolicyForwarding() {
        val gate = IkarFlowPolicyGate(engine) { null }
        val result = gate.evaluate(tuple.copy(protocolNumber = 1), null, emptyList())
        assertEquals(IkarNetworkPolicyEngine.Action.BLOCK, result.decision.action)
        assertEquals("Protocole réseau non pris en charge", result.decision.reason)
    }

    @Test(expected = IllegalArgumentException::class)
    fun invalidPortIsRejected() {
        IkarFlowPolicyGate(engine) { null }.evaluate(tuple.copy(destinationPort = 70000), null, emptyList())
    }
}
