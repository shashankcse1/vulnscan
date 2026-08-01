package com.vulnscan.engine.orchestrator;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Wave 53 — tunable multipliers for {@link RiskScorer}.
 */
public record RiskWeights(
        double exposurePublic,
        double exposureInternal,
        double exposureUnknown,
        double kevBoost,
        double epssMaxBoost,
        double reachable,
        double agentGapCategory,
        double agentGapTag,
        double criticalityBase,
        double criticalityStep
) {
    public static RiskWeights defaults() {
        return new RiskWeights(1.4, 1.0, 1.1, 1.5, 0.5, 1.2, 1.25, 1.2, 0.75, 0.1);
    }

    public Map<String, Object> toMap() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("exposurePublic", exposurePublic);
        m.put("exposureInternal", exposureInternal);
        m.put("exposureUnknown", exposureUnknown);
        m.put("kevBoost", kevBoost);
        m.put("epssMaxBoost", epssMaxBoost);
        m.put("reachable", reachable);
        m.put("agentGapCategory", agentGapCategory);
        m.put("agentGapTag", agentGapTag);
        m.put("criticalityBase", criticalityBase);
        m.put("criticalityStep", criticalityStep);
        return m;
    }

    public static RiskWeights fromMap(Map<String, Object> body, RiskWeights base) {
        RiskWeights b = base == null ? defaults() : base;
        if (body == null || body.isEmpty()) return b;
        return new RiskWeights(
                d(body, "exposurePublic", b.exposurePublic),
                d(body, "exposureInternal", b.exposureInternal),
                d(body, "exposureUnknown", b.exposureUnknown),
                d(body, "kevBoost", b.kevBoost),
                d(body, "epssMaxBoost", b.epssMaxBoost),
                d(body, "reachable", b.reachable),
                d(body, "agentGapCategory", b.agentGapCategory),
                d(body, "agentGapTag", b.agentGapTag),
                d(body, "criticalityBase", b.criticalityBase),
                d(body, "criticalityStep", b.criticalityStep)
        );
    }

    private static double d(Map<String, Object> body, String key, double fallback) {
        Object v = body.get(key);
        if (v == null) return fallback;
        try {
            double n = Double.parseDouble(String.valueOf(v));
            if (Double.isNaN(n) || n < 0.1 || n > 5.0) {
                throw new IllegalArgumentException(key + " must be between 0.1 and 5.0");
            }
            return n;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(key + " must be a number");
        }
    }
}
