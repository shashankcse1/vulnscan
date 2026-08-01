package com.vulnscan.engine.cnapp;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class CnappQueryLimitsTest {

    @Test
    void clampsOversizedAndNonPositive() {
        assertEquals(100, CnappQueryLimits.clamp(9999));
        assertEquals(25, CnappQueryLimits.clamp(0));
        assertEquals(1, CnappQueryLimits.clamp(1));
        assertEquals(50, CnappQueryLimits.clampDigest(80));
        assertEquals(200, CnappQueryLimits.clampHeavy(500));
    }
}
