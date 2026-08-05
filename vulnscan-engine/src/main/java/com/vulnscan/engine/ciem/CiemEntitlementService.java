package com.vulnscan.engine.ciem;

import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * CIEM entitlement graph: principal → actions/resources from inventory policy / role metadata.
 */
@Service
public class CiemEntitlementService {

    private static final Pattern ACTION = Pattern.compile("\"[Aa]ction\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern ACTIONS = Pattern.compile("\"[Aa]ctions?\"\\s*:\\s*\\[([^\\]]+)\\]");
    private static final Pattern RESOURCE = Pattern.compile("\"[Rr]esource\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern AZ_ROLE = Pattern.compile("\"roleDefinitionName\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern AZ_SCOPE = Pattern.compile("\"scope\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern GCP_ROLE = Pattern.compile("\"role\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern GCP_MEMBER = Pattern.compile("\"member\"\\s*:\\s*\"([^\"]+)\"");

    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;

    public CiemEntitlementService(CloudAssetRepository assetRepository,
                                  CloudAssetEdgeRepository edgeRepository) {
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
    }

    public Map<String, Object> entitlements(String principal) {
        return entitlements(principal, null);
    }

    public Map<String, Object> entitlements(String principal, UUID tenantId) {
        if (principal == null || principal.isBlank()) {
            throw new IllegalArgumentException("principal is required (role/user name or ARN)");
        }
        String q = principal.trim().toLowerCase(Locale.ROOT);
        CloudAssetEntity identity = null;
        for (CloudAssetEntity a : identityAssets(tenantId)) {
            if ((a.getName() != null && a.getName().toLowerCase(Locale.ROOT).contains(q))
                    || (a.getExternalId() != null && a.getExternalId().toLowerCase(Locale.ROOT).contains(q))) {
                identity = a;
                break;
            }
        }
        if (identity == null) {
            Map<String, Object> miss = new LinkedHashMap<>();
            miss.put("principal", principal);
            miss.put("found", false);
            miss.put("entitlements", List.of());
            miss.put("message", "No matching identity asset — run CLOUD_INVENTORY / CIEM first");
            miss.put("tenantId", tenantId == null ? null : tenantId.toString());
            return miss;
        }
        Map<String, Object> out = entitlementsFor(identity);
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        return out;
    }

    /**
     * Wiz-style CIEM leaderboard: identities ranked by admin-equivalent + entitlement breadth + reach edges.
     */
    public Map<String, Object> riskyPrincipals(int limit) {
        return riskyPrincipals(limit, null);
    }

    public Map<String, Object> riskyPrincipals(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 100));
        List<Map<String, Object>> rows = new ArrayList<>();
        for (CloudAssetEntity identity : identityAssets(tenantId)) {
            Map<String, Object> detail = entitlementsFor(identity);
            int entitlementCount = ((Number) detail.getOrDefault("entitlementCount", 0)).intValue();
            boolean admin = Boolean.TRUE.equals(detail.get("adminEquivalent"));
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> graph = (List<Map<String, Object>>) detail.getOrDefault("graphEdges", List.of());
            String meta = identity.getMetadataJson() == null ? "" : identity.getMetadataJson().toLowerCase(Locale.ROOT);
            boolean unused = meta.contains("unused") || meta.contains("accessadvisor") || meta.contains("\"lastused\":null");
            int risk = 10 + entitlementCount + (admin ? 40 : 0) + Math.min(20, graph.size() * 2) + (unused && admin ? 15 : 0);
            risk = Math.min(100, risk);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("principal", identity.getName());
            row.put("principalId", identity.getId().toString());
            row.put("externalId", identity.getExternalId());
            row.put("provider", identity.getProvider());
            row.put("adminEquivalent", admin);
            row.put("entitlementCount", entitlementCount);
            row.put("reachEdges", graph.size());
            row.put("unusedPrivilegeSignal", unused);
            row.put("riskScore", risk);
            row.put("severity", risk >= 80 ? "CRITICAL" : risk >= 55 ? "HIGH" : "MEDIUM");
            rows.add(row);
        }
        rows.sort((a, b) -> Integer.compare(
                ((Number) b.get("riskScore")).intValue(),
                ((Number) a.get("riskScore")).intValue()));
        if (rows.size() > cap) rows = new ArrayList<>(rows.subList(0, cap));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("principals", rows);
        out.put("count", rows.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "admin-equivalent × entitlements × graph reach (± unused privilege signal)");
        return out;
    }

    /**
     * Public wrapper over {@link #identityAssets(UUID)} — same identity-asset scan used by
     * {@link #riskyPrincipals} / {@link #entitlements}, exposed for {@code AccessGraphService}
     * (Access Graph pack) without duplicating the tenant-scoped asset lookup.
     */
    public List<CloudAssetEntity> listIdentityAssets(UUID tenantId) {
        return identityAssets(tenantId);
    }

    /** Public wrapper over {@link #isIdentity(String)} for callers outside this package. */
    public static boolean isIdentityType(String type) {
        return isIdentity(type);
    }

    private List<CloudAssetEntity> identityAssets(UUID tenantId) {
        List<CloudAssetEntity> source = tenantId == null
                ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
        List<CloudAssetEntity> out = new ArrayList<>();
        for (CloudAssetEntity a : source) {
            if (isIdentity(a.getAssetType())) out.add(a);
        }
        return out;
    }

    private static boolean isIdentity(String type) {
        if (type == null) return false;
        String t = type.toLowerCase(Locale.ROOT);
        if (t.contains("iam") || t.contains("role") || t.contains("user")
                || t.contains("service-account") || t.contains("principal")
                || t.contains("entra") || t.contains("binding")
                || t.contains("access-key") || t.contains("managed-identity")
                || t.contains("irsa") || t.contains("workload-identity")) {
            return true;
        }
        // Agentic / automation NHIs (AI agents, OAuth apps, CI bots)
        return t.contains("ai-agent") || t.contains("agent-identity") || t.contains("oauth-app")
                || t.contains("github-app") || t.contains("ci-bot") || t.contains("bedrock-agent")
                || t.contains("mcp-agent") || t.contains("bot-identity") || t.contains("automation-account");
    }

    /**
     * Widened to {@code public} (was package-private/private) so {@code AccessGraphService} can
     * reuse the same entitlement/admin/graph-edge computation used by {@link #entitlements} and
     * {@link #riskyPrincipals} instead of re-deriving it. Signature/behavior unchanged.
     */
    public Map<String, Object> entitlementsFor(CloudAssetEntity identity) {
        String meta = identity.getMetadataJson() == null ? "" : identity.getMetadataJson();
        String provider = identity.getProvider() == null ? "" : identity.getProvider().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> ents = new ArrayList<>();

        if ("azure".equals(provider) || meta.contains("roleDefinitionName")) {
            ents.addAll(azureEntitlements(identity, meta));
        } else if ("gcp".equals(provider) || (meta.contains("\"role\"") && meta.contains("roles/"))) {
            ents.addAll(gcpEntitlements(identity, meta));
        } else {
            ents.addAll(awsEntitlements(identity, meta));
        }

        boolean admin = ents.stream().anyMatch(e -> "HIGH".equals(e.get("privilege")))
                || meta.toLowerCase(Locale.ROOT).contains("administratoraccess")
                || meta.toLowerCase(Locale.ROOT).contains("\"roledefinitionname\":\"owner\"")
                || meta.toLowerCase(Locale.ROOT).contains("roles/owner");

        List<Map<String, Object>> graph = new ArrayList<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            if (!e.getFromAssetId().equals(identity.getId()) && !e.getToAssetId().equals(identity.getId())) {
                continue;
            }
            String rel = e.getRelation() == null ? "" : e.getRelation();
            if (!(rel.contains("can-access") || rel.contains("admin") || rel.contains("assumes"))) continue;
            UUID otherId = e.getFromAssetId().equals(identity.getId()) ? e.getToAssetId() : e.getFromAssetId();
            Optional<CloudAssetEntity> other = assetRepository.findById(otherId);
            Map<String, Object> g = new LinkedHashMap<>();
            g.put("relation", rel);
            g.put("targetId", otherId.toString());
            g.put("targetName", other.map(CloudAssetEntity::getName).orElse("?"));
            g.put("targetType", other.map(CloudAssetEntity::getAssetType).orElse("?"));
            graph.add(g);
            if (graph.size() >= 40) break;
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("principal", identity.getName());
        out.put("principalId", identity.getId().toString());
        out.put("externalId", identity.getExternalId());
        out.put("provider", identity.getProvider());
        out.put("found", true);
        out.put("adminEquivalent", admin);
        out.put("entitlements", ents);
        out.put("graphEdges", graph);
        out.put("entitlementCount", ents.size());
        return out;
    }

    private List<Map<String, Object>> awsEntitlements(CloudAssetEntity identity, String meta) {
        List<Map<String, Object>> ents = new ArrayList<>();
        List<String> actions = new ArrayList<>(extractActions(meta));
        List<String> resources = new ArrayList<>(extractResources(meta));
        // Prefer expanded managed policy documents when inventory collected them
        if (meta.contains("ExpandedManagedPolicies")) {
            actions.addAll(extractActions(meta.substring(meta.indexOf("ExpandedManagedPolicies"))));
            resources.addAll(extractResources(meta.substring(meta.indexOf("ExpandedManagedPolicies"))));
            actions = actions.stream().distinct().limit(40).toList();
            resources = resources.stream().distinct().limit(40).toList();
        }
        boolean admin = meta.toLowerCase(Locale.ROOT).contains("administratoraccess")
                || meta.toLowerCase(Locale.ROOT).contains("\"wildcardactions\":true")
                || actions.stream().anyMatch(a -> "*".equals(a) || "*:*".equals(a));
        if (actions.isEmpty() && admin) actions = List.of("*");
        if (resources.isEmpty()) resources = List.of("*");
        for (String action : actions) {
            for (String resource : resources) {
                ents.add(row(identity, action, resource,
                        admin || action.contains("*") ? "HIGH" : "NORMAL"));
                if (ents.size() >= 80) return ents;
            }
        }
        return ents;
    }

    private List<Map<String, Object>> azureEntitlements(CloudAssetEntity identity, String meta) {
        List<Map<String, Object>> ents = new ArrayList<>();
        String role = firstGroup(AZ_ROLE, meta);
        String scope = firstGroup(AZ_SCOPE, meta);
        if (role.isBlank()) role = "Unknown";
        if (scope.isBlank()) scope = identity.getAccountId() == null ? "*" : identity.getAccountId();
        String rl = role.toLowerCase(Locale.ROOT);
        String privilege = rl.contains("owner") || rl.contains("user access") || rl.contains("admin")
                ? "HIGH" : (rl.contains("contributor") ? "HIGH" : "NORMAL");
        // Built-in role → effective action families (control-plane approximation)
        if (rl.contains("owner")) {
            ents.add(row(identity, "AzureRBAC:Owner", scope, "HIGH"));
            ents.add(row(identity, "*", scope, "HIGH"));
            ents.add(row(identity, "Microsoft.Authorization/*", scope, "HIGH"));
        } else if (rl.contains("contributor")) {
            ents.add(row(identity, "*/read", scope, "NORMAL"));
            ents.add(row(identity, "*/write", scope, "HIGH"));
            ents.add(row(identity, "*/action", scope, "HIGH"));
        } else if (rl.contains("reader")) {
            ents.add(row(identity, "*/read", scope, "NORMAL"));
        } else {
            ents.add(row(identity, "AzureRBAC:" + role, scope, privilege));
        }
        return ents;
    }

    private List<Map<String, Object>> gcpEntitlements(CloudAssetEntity identity, String meta) {
        List<Map<String, Object>> ents = new ArrayList<>();
        String role = firstGroup(GCP_ROLE, meta);
        if (role.isBlank()) {
            // fall back to scanning all role occurrences
            Matcher m = GCP_ROLE.matcher(meta);
            while (m.find()) {
                role = m.group(1);
                break;
            }
        }
        if (role.isBlank()) role = "roles/unknown";
        String resource = "projects/" + (identity.getAccountId() == null ? "*" : identity.getAccountId());
        String member = firstGroup(GCP_MEMBER, meta);
        if (!member.isBlank()) {
            // keep member visible in action annotation
        }
        String rl = role.toLowerCase(Locale.ROOT);
        String privilege = rl.contains("owner") || rl.contains("admin") || rl.contains("editor")
                ? "HIGH" : "NORMAL";
        ents.add(row(identity, role, resource, privilege));
        return ents;
    }

    private static Map<String, Object> row(CloudAssetEntity identity, String action, String resource,
                                           String privilege) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("principal", identity.getName());
        row.put("principalId", identity.getId().toString());
        row.put("action", action);
        row.put("resource", resource);
        row.put("effect", "Allow");
        row.put("privilege", privilege);
        return row;
    }

    private static String firstGroup(Pattern p, String meta) {
        Matcher m = p.matcher(meta);
        return m.find() ? m.group(1) : "";
    }

    private static List<String> extractActions(String meta) {
        List<String> out = new ArrayList<>();
        Matcher m = ACTION.matcher(meta);
        while (m.find()) out.add(m.group(1));
        Matcher m2 = ACTIONS.matcher(meta);
        while (m2.find()) {
            for (String part : m2.group(1).split(",")) {
                String a = part.replace("\"", "").trim();
                if (!a.isBlank()) out.add(a);
            }
        }
        return out.stream().distinct().limit(40).toList();
    }

    private static List<String> extractResources(String meta) {
        List<String> out = new ArrayList<>();
        Matcher m = RESOURCE.matcher(meta);
        while (m.find()) out.add(m.group(1));
        return out.stream().distinct().limit(40).toList();
    }
}
