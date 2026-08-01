package com.vulnscan.engine.orchestrator;

import com.vulnscan.core.spi.FindingDraft;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;

public final class FingerprintUtil {

    private FingerprintUtil() {
    }

    public static String ensureFingerprint(FindingDraft draft) {
        if (draft.getFingerprint() != null && !draft.getFingerprint().isBlank()) {
            return truncate(draft.getFingerprint(), 128);
        }
        String raw = String.join("|",
                nullToEmpty(draft.getCategory() == null ? null : draft.getCategory().name()),
                nullToEmpty(draft.getTitle()),
                nullToEmpty(draft.getCveId()),
                nullToEmpty(draft.getPackageName()),
                nullToEmpty(draft.getLocation()),
                nullToEmpty(draft.getEcosystem()));
        return sha256(raw);
    }

    /** Persistable fingerprint length (FindingEntity column is 128). */
    public static String truncate(String fingerprint, int max) {
        if (fingerprint == null) {
            return "";
        }
        if (fingerprint.length() <= max) {
            return fingerprint;
        }
        // Keep prefix for readability + hash suffix for uniqueness
        String hash = sha256(fingerprint);
        int keep = Math.max(8, max - 17);
        return fingerprint.substring(0, keep) + "…" + hash.substring(0, 16);
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }

    private static String sha256(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hashed).substring(0, 32);
        } catch (Exception e) {
            return Integer.toHexString(value.hashCode());
        }
    }
}
