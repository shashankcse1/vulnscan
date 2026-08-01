package com.vulnscan.engine.cnapp;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Shared helpers for Wave 24 Twenty Pack cue endpoints (reuses FortyPackSupport shapes). */
final class TwentyPackSupport {

    private TwentyPackSupport() {}

    static int cap(int limit) {
        return FortyPackSupport.cap(limit);
    }

    static Map<String, Object> out(List<Map<String, Object>> items, UUID tenantId, String cue) {
        return FortyPackSupport.out(items, tenantId, cue);
    }

    static Map<String, Object> row(String severity, String reason, Map<String, Object> base) {
        Map<String, Object> m = new LinkedHashMap<>(base);
        m.put("severity", severity);
        m.put("reason", reason);
        return m;
    }
}
