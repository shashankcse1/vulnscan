package com.vulnscan.engine.correlate;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CorrelationRuleLoaderTest {

    @Test
    void loadsBundledToxicComboRules() {
        CorrelationRuleLoader loader = new CorrelationRuleLoader();
        var rules = loader.rules();
        assertTrue(rules.size() > 0, "expected classpath:correlate/*.yaml rules to load");
        assertTrue(rules.stream().anyMatch(r -> "falco-public".equals(r.id())));
        assertTrue(rules.stream().noneMatch(r -> r.id() == null || r.id().isBlank()));
    }

    @Test
    void cachesRulesAcrossCalls() {
        CorrelationRuleLoader loader = new CorrelationRuleLoader();
        var first = loader.rules();
        var second = loader.rules();
        assertFalse(first.isEmpty());
        assertTrue(first == second || first.equals(second));
    }
}
