package com.vulnscan.engine.edr;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EdrActionGateTest {

    @Test
    void requiresConfirmAndReason() {
        assertThrows(IllegalArgumentException.class, () -> EdrActionGate.requireConfirmed(null, "contain"));
        assertThrows(IllegalArgumentException.class, () -> EdrActionGate.requireConfirmed(Map.of(), "contain"));
        assertThrows(IllegalArgumentException.class, () ->
                EdrActionGate.requireConfirmed(Map.of("confirmAction", true, "reason", "x"), "contain"));
        assertThrows(IllegalArgumentException.class, () ->
                EdrActionGate.requireConfirmed(Map.of("confirmAction", false, "reason", "long-enough"), "contain"));
        assertDoesNotThrow(() ->
                EdrActionGate.requireConfirmed(Map.of("confirmAction", true, "reason", "incident-42"), "contain"));
    }

    @Test
    void acceptStringConfirmActionTrue() {
        assertDoesNotThrow(() ->
                EdrActionGate.requireConfirmed(Map.of("confirmAction", "true", "reason", "string-ok"), "contain"));
        assertThrows(IllegalArgumentException.class, () ->
                EdrActionGate.requireConfirmed(Map.of("confirmAction", "yes", "reason", "string-no"), "contain"));
    }

    @Test
    void dryRunAndReasonHelpers() {
        assertFalse(EdrActionGate.dryRun(null));
        assertFalse(EdrActionGate.dryRun(Map.of()));
        assertTrue(EdrActionGate.dryRun(Map.of("dryRun", true)));
        assertTrue(EdrActionGate.dryRun(Map.of("dryRun", "true")));
        assertFalse(EdrActionGate.dryRun(Map.of("dryRun", false)));

        assertEquals("", EdrActionGate.reason(null));
        assertEquals("", EdrActionGate.reason(Map.of()));
        assertEquals("abc", EdrActionGate.reason(Map.of("reason", "  abc  ")));
    }

    @Test
    void rtrTemplatesExactOnly() {
        assertDoesNotThrow(() -> EdrActionGate.requireAllowedRtrTemplate("ps"));
        assertDoesNotThrow(() -> EdrActionGate.requireAllowedRtrTemplate(" PS "));
        assertDoesNotThrow(() -> EdrActionGate.requireAllowedRtrTemplate("hostname"));
        assertThrows(IllegalArgumentException.class, () -> EdrActionGate.requireAllowedRtrTemplate(null));
        assertThrows(IllegalArgumentException.class, () -> EdrActionGate.requireAllowedRtrTemplate(""));
        assertThrows(IllegalArgumentException.class, () -> EdrActionGate.requireAllowedRtrTemplate("ps -ef"));
        assertThrows(IllegalArgumentException.class, () -> EdrActionGate.requireAllowedRtrTemplate("quarantine"));
        assertThrows(IllegalArgumentException.class, () -> EdrActionGate.requireAllowedRtrTemplate("get"));
        assertTrue(EdrActionGate.rtrTemplates().contains("ifconfig"));
        assertTrue(EdrActionGate.rtrTemplates().contains("ipconfig"));
        assertFalse(EdrActionGate.rtrTemplates().contains("quarantine"));
    }

    @Test
    void actionsEnabledDefaultsTrueOutsideProd() {
        String prev = System.getProperty("spring.profiles.active");
        try {
            System.clearProperty("spring.profiles.active");
            // When EDR env unset and not prod: ON for local/lab.
            assertTrue(EdrActionGate.actionsEnabled());
        } finally {
            if (prev != null) System.setProperty("spring.profiles.active", prev);
            else System.clearProperty("spring.profiles.active");
        }
    }

    @Test
    void actionsEnabledDefaultsFalseInProdProfile() {
        String prev = System.getProperty("spring.profiles.active");
        try {
            System.setProperty("spring.profiles.active", "prod");
            assertFalse(EdrActionGate.actionsEnabled());
        } finally {
            if (prev != null) System.setProperty("spring.profiles.active", prev);
            else System.clearProperty("spring.profiles.active");
        }
    }
}
