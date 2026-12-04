package com.ikar.assistant.security

import org.junit.Assert.assertEquals
import org.junit.Test

class IkarNetworkPolicyEngineTest {
    private val engine = IkarNetworkPolicyEngine()
    private val flow = IkarNetworkPolicyEngine.Flow(
        uid = 10234,
        packageName = "com.android.chrome",
        destinationHost = "ads.example.com",
        destinationIp = "192.0.2.44",
        destinationPort = 443,
        protocol = IkarNetworkPolicyEngine.Protocol.TCP
    )

    @Test fun userBlockWinsOverUserAllow() {
        val rules = listOf(
            rule("allow", IkarNetworkPolicyEngine.Action.ALLOW, IkarNetworkPolicyEngine.Source.USER),
            rule("block", IkarNetworkPolicyEngine.Action.BLOCK, IkarNetworkPolicyEngine.Source.USER)
        )
        assertEquals("block", engine.evaluate(flow, rules).ruleId)
    }

    @Test fun confirmedThreatCannotBeOverriddenByAllow() {
        val decision = engine.evaluate(
            flow,
            listOf(rule("allow", IkarNetworkPolicyEngine.Action.ALLOW, IkarNetworkPolicyEngine.Source.USER)),
            knownThreat = true
        )
        assertEquals(IkarNetworkPolicyEngine.Action.BLOCK, decision.action)
        assertEquals(IkarNetworkPolicyEngine.Source.THREAT_INTEL, decision.source)
    }

    @Test fun domainRuleMatchesSubdomainsOnlyAtLabelBoundary() {
        val domainRule = IkarNetworkPolicyEngine.Rule(
            id = "domain-block", action = IkarNetworkPolicyEngine.Action.BLOCK,
            source = IkarNetworkPolicyEngine.Source.USER, domain = "example.com"
        )
        assertEquals("domain-block", engine.evaluate(flow, listOf(domainRule)).ruleId)
        val unrelated = flow.copy(destinationHost = "notexample.com")
        assertEquals(IkarNetworkPolicyEngine.Action.ALLOW, engine.evaluate(unrelated, listOf(domainRule)).action)
    }

    @Test fun cidrRuleMatchesIpv4Network() {
        val cidrRule = IkarNetworkPolicyEngine.Rule(
            id = "cidr", action = IkarNetworkPolicyEngine.Action.BLOCK,
            source = IkarNetworkPolicyEngine.Source.USER, ipOrCidr = "192.0.2.0/24"
        )
        assertEquals("cidr", engine.evaluate(flow, listOf(cidrRule)).ruleId)
    }

    @Test fun expiredRulesAreIgnored() {
        val expired = rule("expired", IkarNetworkPolicyEngine.Action.BLOCK, IkarNetworkPolicyEngine.Source.USER)
            .copy(expiresAtEpochMillis = 10)
        assertEquals(
            IkarNetworkPolicyEngine.Action.ALLOW,
            engine.evaluate(flow, listOf(expired), nowEpochMillis = 11).action
        )
    }

    @Test fun protocolAndPortAreMatched() {
        val udpOnly = rule("udp", IkarNetworkPolicyEngine.Action.BLOCK, IkarNetworkPolicyEngine.Source.USER)
            .copy(protocol = IkarNetworkPolicyEngine.Protocol.UDP)
        assertEquals(IkarNetworkPolicyEngine.Action.ALLOW, engine.evaluate(flow, listOf(udpOnly)).action)
    }

    private fun rule(
        id: String,
        action: IkarNetworkPolicyEngine.Action,
        source: IkarNetworkPolicyEngine.Source
    ) = IkarNetworkPolicyEngine.Rule(id = id, action = action, source = source)
}
