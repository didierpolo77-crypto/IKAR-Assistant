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

    @Test fun userBlockWinsOverUserAllowRegardlessOfInputOrder() {
        val allow = rule("allow", IkarNetworkPolicyEngine.Action.ALLOW, IkarNetworkPolicyEngine.Source.USER)
        val block = rule("block", IkarNetworkPolicyEngine.Action.BLOCK, IkarNetworkPolicyEngine.Source.USER)
        assertEquals("block", engine.evaluate(flow, listOf(allow, block)).ruleId)
        assertEquals("block", engine.evaluate(flow, listOf(block, allow)).ruleId)
    }

    @Test fun logOnlyRuleProducesDistinctNonBlockingDecision() {
        val logOnly = rule("observe", IkarNetworkPolicyEngine.Action.LOG_ONLY, IkarNetworkPolicyEngine.Source.USER)
        val decision = engine.evaluate(flow, listOf(logOnly))
        assertEquals(IkarNetworkPolicyEngine.Action.LOG_ONLY, decision.action)
        assertEquals("observe", decision.ruleId)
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

    @Test fun cidrRuleMatchesIpv6Network() {
        val ipv6Flow = flow.copy(destinationIp = "2001:db8:1::5")
        val rule = IkarNetworkPolicyEngine.Rule(
            id = "ipv6-cidr", action = IkarNetworkPolicyEngine.Action.BLOCK,
            source = IkarNetworkPolicyEngine.Source.USER, ipOrCidr = "2001:db8::/32"
        )
        assertEquals("ipv6-cidr", engine.evaluate(ipv6Flow, listOf(rule)).ruleId)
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

    @Test fun higherPriorityWinsWithinSamePolicyClass() {
        val low = rule("low", IkarNetworkPolicyEngine.Action.BLOCK, IkarNetworkPolicyEngine.Source.USER)
            .copy(priority = 1)
        val high = rule("high", IkarNetworkPolicyEngine.Action.BLOCK, IkarNetworkPolicyEngine.Source.USER)
            .copy(priority = 10)
        assertEquals("high", engine.evaluate(flow, listOf(low, high)).ruleId)
    }

    @Test fun moreSpecificRuleWinsWhenPrioritiesAreEqual() {
        val broad = rule("broad", IkarNetworkPolicyEngine.Action.BLOCK, IkarNetworkPolicyEngine.Source.USER)
        val specific = broad.copy(id = "specific", port = 443, protocol = IkarNetworkPolicyEngine.Protocol.TCP)
        assertEquals("specific", engine.evaluate(flow, listOf(broad, specific)).ruleId)
    }

    @Test fun packageRuleMatchesOnlyTheAttributedInstalledApplication() {
        val appRule = rule("chrome", IkarNetworkPolicyEngine.Action.BLOCK, IkarNetworkPolicyEngine.Source.USER)
            .copy(packageName = "com.android.chrome")
        assertEquals(IkarNetworkPolicyEngine.Action.BLOCK, engine.evaluate(flow, listOf(appRule)).action)
        assertEquals(
            IkarNetworkPolicyEngine.Action.ALLOW,
            engine.evaluate(flow.copy(packageName = "com.example.other"), listOf(appRule)).action
        )
    }

    @Test fun appRuleDoesNotMatchUnknownUidEvenIfPackageNameIsPresent() {
        val unknownFlow = flow.copy(uid = null)
        val appRule = rule("chrome", IkarNetworkPolicyEngine.Action.BLOCK, IkarNetworkPolicyEngine.Source.APP_DEFAULT)
            .copy(packageName = "com.android.chrome")
        assertEquals(IkarNetworkPolicyEngine.Action.ALLOW, engine.evaluate(unknownFlow, listOf(appRule)).action)
    }

    @Test fun hostnameIsNeverAcceptedAsAnIpLiteral() {
        val hostFlow = flow.copy(destinationIp = "localhost")
        val ipRule = rule("loopback", IkarNetworkPolicyEngine.Action.BLOCK, IkarNetworkPolicyEngine.Source.USER)
            .copy(ipOrCidr = "127.0.0.0/8")
        assertEquals(IkarNetworkPolicyEngine.Action.ALLOW, engine.evaluate(hostFlow, listOf(ipRule)).action)
    }

    private fun rule(
        id: String,
        action: IkarNetworkPolicyEngine.Action,
        source: IkarNetworkPolicyEngine.Source
    ) = IkarNetworkPolicyEngine.Rule(id = id, action = action, source = source)
}
