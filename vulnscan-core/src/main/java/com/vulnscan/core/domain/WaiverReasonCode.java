package com.vulnscan.core.domain;

/**
 * CISO-standard exception / waiver reason codes for suppressions.
 */
public enum WaiverReasonCode {
    FALSE_POSITIVE,
    ACCEPTED_RISK,
    COMPENSATING_CONTROL,
    WONT_FIX,
    DUPLICATE,
    PENDING_FIX,
    OTHER;

    public static WaiverReasonCode from(String raw) {
        if (raw == null || raw.isBlank()) return ACCEPTED_RISK;
        String n = raw.trim().toUpperCase().replace('-', '_').replace(' ', '_');
        for (WaiverReasonCode c : values()) {
            if (c.name().equals(n)) return c;
        }
        // fuzzy match from free-text reasons
        String lower = raw.toLowerCase();
        if (lower.contains("false positive") || lower.contains("fp")) return FALSE_POSITIVE;
        if (lower.contains("compensat")) return COMPENSATING_CONTROL;
        if (lower.contains("won't") || lower.contains("wont") || lower.contains("will not")) return WONT_FIX;
        if (lower.contains("duplicate")) return DUPLICATE;
        if (lower.contains("pending") || lower.contains("fix in progress")) return PENDING_FIX;
        if (lower.contains("accept")) return ACCEPTED_RISK;
        return OTHER;
    }
}
