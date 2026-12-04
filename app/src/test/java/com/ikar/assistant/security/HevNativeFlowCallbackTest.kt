package com.ikar.assistant.security

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Test

class HevNativeFlowCallbackTest {
    @After
    fun reset() {
        HevNativeFlowCallback.clearPolicyGate()
    }

    @Test
    fun missingPolicyAllowsTransportButDoesNotClaimEnforcement() {
        assertEquals(
            HevNativeFlowCallback.ALLOW,
            HevNativeFlowCallback.onNativeFlow(6, "10.0.0.2", 43122, "203.0.113.8", 443)
        )
    }

    @Test
    fun callbackPreservesOriginalTupleForPolicy() {
        var observed: HevNativeFlowCallback.OriginalFlow? = null
        HevNativeFlowCallback.setEvaluatorForTest {
            observed = it
            true
        }

        assertEquals(
            HevNativeFlowCallback.ALLOW,
            HevNativeFlowCallback.onNativeFlow(17, "10.0.0.3", 53000, "198.51.100.7", 53)
        )
        assertEquals(17, observed?.protocol)
        assertEquals("10.0.0.3", observed?.sourceAddress)
        assertEquals(53000, observed?.sourcePort)
        assertEquals("198.51.100.7", observed?.destinationAddress)
        assertEquals(53, observed?.destinationPort)
    }

    @Test
    fun policyBlockIsReturnedSynchronouslyToNativeCode() {
        HevNativeFlowCallback.setEvaluatorForTest { false }
        assertEquals(
            HevNativeFlowCallback.BLOCK,
            HevNativeFlowCallback.onNativeFlow(6, "10.0.0.2", 40000, "192.0.2.4", 443)
        )
    }

    @Test
    fun callbackFailureFailsClosed() {
        HevNativeFlowCallback.setEvaluatorForTest { error("policy failure") }
        assertEquals(
            HevNativeFlowCallback.BLOCK,
            HevNativeFlowCallback.onNativeFlow(6, "10.0.0.2", 40000, "192.0.2.4", 443)
        )
    }
}
