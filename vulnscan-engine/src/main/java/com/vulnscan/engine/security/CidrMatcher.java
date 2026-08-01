package com.vulnscan.engine.security;

import java.util.Collection;
import java.util.List;

/** Wave 33 — simple IPv4 CIDR / exact-match allowlist. */
public final class CidrMatcher {

    private CidrMatcher() {}

    public static boolean isAllowed(String clientIp, Collection<String> cidrs) {
        if (cidrs == null || cidrs.isEmpty()) return true;
        if (clientIp == null || clientIp.isBlank()) return false;
        String ip = normalize(clientIp);
        if ("::1".equals(ip) || "0:0:0:0:0:0:0:1".equals(ip)) ip = "127.0.0.1";
        if (ip.contains(":")) {
            // IPv6: only exact match against entries
            for (String c : cidrs) {
                if (c != null && c.trim().equalsIgnoreCase(clientIp.trim())) return true;
            }
            return false;
        }
        long addr = ipv4ToLong(ip);
        if (addr < 0) return false;
        for (String raw : cidrs) {
            if (raw == null || raw.isBlank()) continue;
            String c = raw.trim();
            if (!c.contains("/")) {
                if (c.equals(ip)) return true;
                continue;
            }
            String[] parts = c.split("/", 2);
            long network = ipv4ToLong(parts[0].trim());
            int prefix;
            try {
                prefix = Integer.parseInt(parts[1].trim());
            } catch (NumberFormatException e) {
                continue;
            }
            if (network < 0 || prefix < 0 || prefix > 32) continue;
            long mask = prefix == 0 ? 0L : (0xFFFFFFFFL << (32 - prefix)) & 0xFFFFFFFFL;
            if ((addr & mask) == (network & mask)) return true;
        }
        return false;
    }

    static String normalize(String ip) {
        String t = ip.trim();
        if (t.startsWith("[") && t.contains("]")) {
            t = t.substring(1, t.indexOf(']'));
        }
        int pct = t.indexOf('%');
        if (pct > 0) t = t.substring(0, pct);
        return t;
    }

    static long ipv4ToLong(String ip) {
        String[] parts = ip.split("\\.");
        if (parts.length != 4) return -1;
        long v = 0;
        try {
            for (String p : parts) {
                int n = Integer.parseInt(p);
                if (n < 0 || n > 255) return -1;
                v = (v << 8) | n;
            }
        } catch (NumberFormatException e) {
            return -1;
        }
        return v & 0xFFFFFFFFL;
    }

    public static List<String> sample() {
        return List.of("10.0.0.0/8", "192.168.0.0/16", "127.0.0.1");
    }
}
