package com.vulnscan.engine.edr;

import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Safety gate for high-impact EDR actions (contain, RTR).
 * Requires explicit confirmAction=true + reason; supports dryRun.
 * Prod profile defaults actions OFF unless VULNSCAN_EDR_ACTIONS=true.
 */
public final class EdrActionGate {

    private static final Set<String> RTR_TEMPLATES = Set.of(
            "ps", "netstat", "ls", "env", "hostname", "ifconfig", "ipconfig"
    );

    private EdrActionGate() {}

    public static void requireConfirmed(Map<String, ?> body, String actionName) {
        if (body == null) {
            throw new IllegalArgumentException(actionName
                    + " requires body {confirmAction:true, reason:\"...\", dryRun?:false}");
        }
        Object confirm = body.get("confirmAction");
        boolean ok = confirm instanceof Boolean b ? b
                : "true".equalsIgnoreCase(String.valueOf(confirm));
        if (!ok) {
            throw new IllegalArgumentException(actionName
                    + " requires confirmAction=true (destructive / high-impact EDR action)");
        }
        Object reasonObj = body.get("reason");
        String reason = reasonObj == null ? "" : String.valueOf(reasonObj).trim();
        if (reason.length() < 4) {
            throw new IllegalArgumentException(actionName + " requires reason (min 4 chars) for audit");
        }
    }

    public static boolean dryRun(Map<String, ?> body) {
        if (body == null) return false;
        Object d = body.get("dryRun");
        return d instanceof Boolean b ? b : "true".equalsIgnoreCase(String.valueOf(d));
    }

    public static String reason(Map<String, ?> body) {
        if (body == null) return "";
        Object reasonObj = body.get("reason");
        return reasonObj == null ? "" : String.valueOf(reasonObj).trim();
    }

    /** Exact template match only — no arbitrary arguments. */
    public static void requireAllowedRtrTemplate(String command) {
        if (command == null || command.isBlank()) {
            throw new IllegalArgumentException("command required");
        }
        String c = command.trim().toLowerCase(Locale.ROOT);
        if (!RTR_TEMPLATES.contains(c)) {
            throw new IllegalArgumentException(
                    "RTR limited to exact templates: " + RTR_TEMPLATES
                            + " (no arguments; quarantine/get deferred)");
        }
    }

    public static Set<String> rtrTemplates() {
        return RTR_TEMPLATES;
    }

    /**
     * Env: {@code VULNSCAN_EDR_ACTIONS} (legacy {@code VULNSCAN_FALCON_ACTIONS}).
     * When unset: OFF if Spring {@code prod} profile active, otherwise ON (dev/lab).
     */
    public static boolean actionsEnabled() {
        String v = System.getenv("VULNSCAN_EDR_ACTIONS");
        if (v == null || v.isBlank()) {
            v = System.getenv("VULNSCAN_FALCON_ACTIONS");
        }
        if (v == null || v.isBlank()) {
            return !prodProfileActive();
        }
        v = v.trim();
        return !"false".equalsIgnoreCase(v) && !"0".equals(v);
    }

    static boolean prodProfileActive() {
        String profiles = System.getenv("SPRING_PROFILES_ACTIVE");
        if (profiles == null || profiles.isBlank()) {
            profiles = System.getProperty("spring.profiles.active", "");
        }
        for (String p : profiles.split(",")) {
            if ("prod".equalsIgnoreCase(p.trim())) return true;
        }
        return false;
    }
}
