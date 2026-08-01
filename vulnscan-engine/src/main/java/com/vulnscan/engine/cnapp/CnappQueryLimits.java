package com.vulnscan.engine.cnapp;

/**
 * Wave 14 — unified CNAPP list perf caps (controllers/services should prefer these over ad-hoc Math.min).
 */
public final class CnappQueryLimits {

    /** Default page size for most CNAPP list GETs. */
    public static final int DEFAULT = 25;
    /** Hard ceiling for list endpoints (oversized ?limit= clamped here). */
    public static final int MAX = 100;
    /** Digests / board / scoreboard style feeds. */
    public static final int DIGEST_MAX = 50;
    /** Issues / heavy graph walks. */
    public static final int HEAVY_MAX = 200;

    private CnappQueryLimits() {}

    public static int clamp(int limit) {
        return clamp(limit, 1, MAX, DEFAULT);
    }

    public static int clampDigest(int limit) {
        return clamp(limit, 1, DIGEST_MAX, Math.min(DEFAULT, DIGEST_MAX));
    }

    public static int clampHeavy(int limit) {
        return clamp(limit, 1, HEAVY_MAX, DEFAULT);
    }

    public static int clamp(int limit, int min, int max, int dflt) {
        if (limit <= 0) return dflt;
        return Math.max(min, Math.min(max, limit));
    }
}
