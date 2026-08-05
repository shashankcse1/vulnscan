package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEntity;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Shared Non-Human Identity classification + lifecycle heuristics used by Access Graph,
 * orphaned-NHI cleanup, and identity-risk scoring.
 * <p>
 * Honest scope: substring/metadata cues over inventory assets — not live IdP sync,
 * vault rotation, or continuous authorization for agentic AI.
 */
public final class NhiClassifier {

    private static final Pattern LAST_USED = Pattern.compile("\"lastUsed\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern KEY_AGE_DAYS = Pattern.compile(
            "(?i)\"(?:keyAgeDays|credentialAgeDays|secretAgeDays|ageDays)\"\\s*:\\s*(\\d+)");
    private static final Pattern CREATED_DAYS_AGO = Pattern.compile(
            "(?i)\"(?:createdDaysAgo|daysSinceCreated)\"\\s*:\\s*(\\d+)");
    private static final Pattern ROTATION_DUE = Pattern.compile(
            "(?i)\"(?:rotationDue|needsRotation|rotateRequired)\"\\s*:\\s*true");

    /** Canonical NHI asset-type substrings (service accounts, roles, keys, workloads). */
    public static final Set<String> NHI_TYPE_HINTS = Set.of(
            "service-account", "iam-role", "managed-identity", "lambda", "irsa",
            "workload-identity", "access-key", "service-principal", "instance-profile",
            "oidc-role", "task-role", "execution-role");

    /** Agentic / automation identity type substrings (AI agents, bots, OAuth apps, CI). */
    public static final Set<String> AGENTIC_TYPE_HINTS = Set.of(
            "ai-agent", "agent-identity", "bedrock-agent", "copilot", "mcp-agent",
            "oauth-app", "github-app", "ci-bot", "automation-account", "bot-identity",
            "webhook-identity", "actions-oidc");

    /** Name/metadata tokens that mark agentic or automation NHIs when type is generic. */
    private static final List<String> AGENTIC_BLOB_HINTS = List.of(
            "ai-agent", "ai_agent", "agentic", "bedrock-agent", "copilot-studio",
            "mcp-server", "mcp_server", "openai-assistant", "github-app", "oauth-app",
            "ci-bot", "dependabot", "renovate-bot", "webhook-bot", "automation-runbook",
            "service-principal-agent");

    /** Stale credential age threshold (days) for rotation cues. */
    public static final int ROTATION_STALE_DAYS = 90;

    private NhiClassifier() {
    }

    public static boolean isNhiType(String type) {
        if (type == null) return false;
        String t = type.toLowerCase(Locale.ROOT);
        if (containsAny(t, NHI_TYPE_HINTS) || containsAny(t, AGENTIC_TYPE_HINTS)) return true;
        // Name-like fallbacks for loosely typed inventory
        return t.contains("serviceaccount") || t.contains("workloadidentity");
    }

    public static boolean isAgentic(CloudAssetEntity identity) {
        if (identity == null) return false;
        String type = identity.getAssetType() == null ? "" : identity.getAssetType().toLowerCase(Locale.ROOT);
        if (containsAny(type, AGENTIC_TYPE_HINTS)) return true;
        String blob = blob(identity).toLowerCase(Locale.ROOT);
        for (String hint : AGENTIC_BLOB_HINTS) {
            if (blob.contains(hint)) return true;
        }
        return false;
    }

    public static boolean isUnused(CloudAssetEntity identity) {
        if (identity == null) return false;
        String meta = identity.getMetadataJson() == null ? "" : identity.getMetadataJson();
        String lower = meta.toLowerCase(Locale.ROOT);
        if (lower.contains("\"unused\":true") || lower.contains("accessadvisor")) return true;
        if (lower.contains("\"lastused\":null")) return true;
        Matcher m = LAST_USED.matcher(meta);
        if (!m.find()) return lower.contains("unused");
        String v = m.group(1).toLowerCase(Locale.ROOT);
        return v.contains("never") || v.contains("null") || v.equals("n/a") || v.isBlank();
    }

    public static String lastUsed(CloudAssetEntity identity) {
        if (identity == null || identity.getMetadataJson() == null) return null;
        Matcher m = LAST_USED.matcher(identity.getMetadataJson());
        return m.find() ? m.group(1) : null;
    }

    public static List<String> owners(CloudAssetEntity identity) {
        if (identity == null) return List.of();
        return AttackPathRankerService.ownersFromTags(identity.getTagsJson());
    }

    public static boolean ownerless(CloudAssetEntity identity) {
        return owners(identity).isEmpty();
    }

    /**
     * Credential age in days from metadata when collectors expose it; {@code -1} if unknown.
     */
    public static int credentialAgeDays(CloudAssetEntity identity) {
        if (identity == null || identity.getMetadataJson() == null) return -1;
        String meta = identity.getMetadataJson();
        Matcher m = KEY_AGE_DAYS.matcher(meta);
        if (m.find()) return Integer.parseInt(m.group(1));
        Matcher c = CREATED_DAYS_AGO.matcher(meta);
        if (c.find()) return Integer.parseInt(c.group(1));
        return -1;
    }

    public static boolean rotationOverdue(CloudAssetEntity identity) {
        if (identity == null) return false;
        String meta = identity.getMetadataJson() == null ? "" : identity.getMetadataJson();
        if (ROTATION_DUE.matcher(meta).find()) return true;
        int age = credentialAgeDays(identity);
        return age >= ROTATION_STALE_DAYS;
    }

    /**
     * Lifecycle label for NHI governance:
     * {@code ORPHANED} (unused + no edges), {@code UNUSED}, {@code ROTATION_DUE},
     * {@code OWNERLESS}, {@code AGENTIC}, or {@code ACTIVE}.
     */
    public static String lifecycleStatus(CloudAssetEntity identity, boolean hasGraphEdges) {
        boolean unused = isUnused(identity);
        if (unused && !hasGraphEdges) return "ORPHANED";
        if (unused) return "UNUSED";
        if (!hasGraphEdges) return "ORPHANED";
        if (rotationOverdue(identity)) return "ROTATION_DUE";
        if (ownerless(identity)) return "OWNERLESS";
        if (isAgentic(identity)) return "AGENTIC";
        return "ACTIVE";
    }

    public static List<String> challengeTags(CloudAssetEntity identity, boolean hasGraphEdges,
                                             boolean admin, boolean externalTrust,
                                             boolean reachesSensitiveOrPublic) {
        LinkedHashSet<String> tags = new LinkedHashSet<>();
        if (ownerless(identity)) tags.add("OWNERSHIP_GAP");
        if (isUnused(identity) || !hasGraphEdges) tags.add("LIFECYCLE_GAP");
        if (rotationOverdue(identity)) tags.add("ROTATION_GAP");
        if (admin) tags.add("STANDING_PRIVILEGE");
        if (isAgentic(identity)) tags.add("AGENTIC_AI");
        if (externalTrust) tags.add("THIRD_PARTY_TRUST");
        if (reachesSensitiveOrPublic) tags.add("BLAST_RADIUS");
        if (tags.isEmpty()) tags.add("GOVERNED");
        return List.copyOf(tags);
    }

    public static List<String> recommendations(CloudAssetEntity identity, boolean hasGraphEdges,
                                               boolean admin) {
        List<String> recs = new ArrayList<>();
        if (ownerless(identity)) {
            recs.add("Assign an owner/team tag before next access review");
        }
        if (isUnused(identity) || !hasGraphEdges) {
            recs.add("Review and disable/delete unused non-human identity");
        }
        if (rotationOverdue(identity)) {
            recs.add("Rotate long-lived credential (age ≥ " + ROTATION_STALE_DAYS + " days)");
        }
        if (admin) {
            recs.add("Reduce standing admin to least privilege or JIT elevation");
        }
        if (isAgentic(identity)) {
            recs.add("Scope agent tools/data access; prefer short-lived workload identity");
        }
        if (recs.isEmpty()) {
            recs.add("Keep entitlement reviews on cadence");
        }
        return recs;
    }

    /**
     * Unified NHI risk score (0–100): admin, unused, ownerless, orphaned edges,
     * agentic, external trust, sensitive/public reach, rotation, entitlement fanout.
     */
    public static int riskScore(boolean admin, boolean unused, boolean ownerless, boolean noEdges,
                                boolean agentic, boolean externalTrust, boolean blastRadius,
                                boolean rotationDue, int entitlementCount) {
        int score = (admin ? 40 : 0)
                + (unused ? 20 : 0)
                + (ownerless ? 15 : 0)
                + (noEdges ? 10 : 0)
                + (agentic ? 15 : 0)
                + (externalTrust ? 10 : 0)
                + (blastRadius ? 15 : 0)
                + (rotationDue ? 10 : 0)
                + Math.min(15, Math.max(0, entitlementCount));
        return Math.min(100, score);
    }

    public static String severityForScore(int score) {
        if (score >= 70) return "CRITICAL";
        if (score >= 40) return "HIGH";
        if (score >= 20) return "MEDIUM";
        return "LOW";
    }

    private static boolean containsAny(String haystack, Set<String> needles) {
        for (String n : needles) {
            if (haystack.contains(n)) return true;
        }
        return false;
    }

    private static String blob(CloudAssetEntity a) {
        return (a.getName() == null ? "" : a.getName()) + " "
                + (a.getAssetType() == null ? "" : a.getAssetType()) + " "
                + (a.getExternalId() == null ? "" : a.getExternalId()) + " "
                + (a.getTagsJson() == null ? "" : a.getTagsJson()) + " "
                + (a.getMetadataJson() == null ? "" : a.getMetadataJson());
    }
}
