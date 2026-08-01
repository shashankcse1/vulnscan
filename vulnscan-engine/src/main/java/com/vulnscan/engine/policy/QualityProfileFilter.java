package com.vulnscan.engine.policy;

import java.util.Map;
import java.util.Set;

/**
 * Wave 68 — filter applied by BuiltinSastEngine.
 * When {@code enabled} is false, all rules run (legacy default).
 */
public record QualityProfileFilter(
        boolean enabled,
        Set<String> activeRuleKeys,
        Map<String, String> severityOverrides,
        String source
) {
    public static QualityProfileFilter disabled() {
        return new QualityProfileFilter(false, Set.of(), Map.of(), "none");
    }

    public boolean allows(String ruleKey) {
        if (!enabled) return true;
        return ruleKey != null && activeRuleKeys.contains(ruleKey);
    }

    public String severityOverride(String ruleKey) {
        return severityOverrides == null ? null : severityOverrides.get(ruleKey);
    }
}
