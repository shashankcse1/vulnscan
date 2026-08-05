package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.ciem.CiemEntitlementService;
import org.springframework.stereotype.Service;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Queue;
import java.util.Set;
import java.util.UUID;
/**
 * Access Graph: Wiz+Veza-inspired identity→resource authorization control-plane over the
 * existing inventory/CIEM graph ({@code cloud_assets} + {@code cloud_asset_edges}).
 * <p>
 * Honest positioning: this is a graph walk over {@code can-access}/{@code admin-of}/
 * {@code assumes}/{@code can-read-secret}/{@code can-decrypt}/{@code contains-sensitive} edges
 * that {@link SecurityGraphService#enrich} and CIEM collectors already populate — <b>not</b> a
 * Veza SaaS identity-security-graph product and <b>not</b> Wiz Identity. There is no live
 * IdP/directory sync, no SoD policy engine, and no continuous access-review workflow here.
 */
@Service
public class AccessGraphService {

    /** Wiz-style data-store asset types (same heuristic family as {@link DspmService}/{@link SecurityGraphService}). */
    private static final Set<String> DATA_TYPE_HINTS = Set.of(
            "s3", "storage", "gcs", "rds", "sql", "cloudsql", "keyvault", "dynamodb",
            "bigquery", "secret", "kms", "ssm-parameter", "bucket", "database", "vault");

    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;
    private final CiemEntitlementService ciemEntitlementService;

    public AccessGraphService(CloudAssetRepository assetRepository,
                              CloudAssetEdgeRepository edgeRepository,
                              CiemEntitlementService ciemEntitlementService) {
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
        this.ciemEntitlementService = ciemEntitlementService;
    }

    // ------------------------------------------------------------------
    // 1) summary
    // ------------------------------------------------------------------

    public Map<String, Object> summary(UUID tenantId) {
        List<CloudAssetEntity> assets = loadAssets(tenantId);
        Map<UUID, CloudAssetEntity> byId = indexById(assets);
        List<CloudAssetEdgeEntity> edges = scopedEdges(assets, byId);
        List<CloudAssetEntity> identities = ciemEntitlementService.listIdentityAssets(tenantId);

        int nhiCount = 0;
        int adminCount = 0;
        int unusedAdminCount = 0;
        int ownerlessNhi = 0;
        int agenticNhi = 0;
        for (CloudAssetEntity identity : identities) {
            boolean nhi = isNhiType(identity.getAssetType()) || NhiClassifier.isAgentic(identity);
            if (nhi) {
                nhiCount++;
                if (NhiClassifier.ownerless(identity)) ownerlessNhi++;
                if (NhiClassifier.isAgentic(identity)) agenticNhi++;
            }
            boolean admin = isAdminEquivalent(identity);
            if (admin) {
                adminCount++;
                if (isUnused(identity)) unusedAdminCount++;
            }
        }

        Set<UUID> dataWithAccess = new LinkedHashSet<>();
        int accessEdgeCount = 0;
        for (CloudAssetEdgeEntity e : edges) {
            if (!isAuthRelation(e.getRelation())) continue;
            accessEdgeCount++;
            CloudAssetEntity to = byId.get(e.getToAssetId());
            if (to != null && isDataStoreType(to.getAssetType())) dataWithAccess.add(to.getId());
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("principals", identities.size());
        out.put("principalCount", identities.size());
        out.put("nhi", nhiCount);
        out.put("nhiCount", nhiCount);
        out.put("ownerlessNhi", ownerlessNhi);
        out.put("agenticNhi", agenticNhi);
        out.put("adminEquivalent", adminCount);
        out.put("admins", adminCount);
        out.put("adminEquivalentCount", adminCount);
        out.put("unusedAdmins", unusedAdminCount);
        out.put("unusedAdminCount", unusedAdminCount);
        out.put("dataStoresWithAccess", dataWithAccess.size());
        out.put("dataReach", dataWithAccess.size());
        out.put("dataReachCount", dataWithAccess.size());
        out.put("accessEdges", accessEdgeCount);
        out.put("accessEdgeCount", accessEdgeCount);
        out.put("edgeCount", edges.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "Wiz+Veza-inspired identity\u2192resource authorization over inventory CIEM edges "
                + "\u2014 not Veza SaaS or Wiz Identity");
        return out;
    }

    // ------------------------------------------------------------------
    // 2) whoCan — reverse walk: resource -> ... -> identity principals
    // ------------------------------------------------------------------

    public Map<String, Object> whoCan(String resourceQuery, int limit, UUID tenantId) {
        int cap = clamp(limit, 1, 100, 25);
        List<CloudAssetEntity> assets = loadAssets(tenantId);
        Map<UUID, CloudAssetEntity> byId = indexById(assets);
        List<CloudAssetEdgeEntity> edges = scopedEdges(assets, byId);
        Map<UUID, List<CloudAssetEdgeEntity>> inAuthAdj = buildInAdjacency(edges);

        List<CloudAssetEntity> matches = matchAssets(assets, resourceQuery, 25);
        List<Map<String, Object>> rows = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (CloudAssetEntity resource : matches) {
            for (Map<String, Object> row : reversePrincipalsFor(resource, byId, inAuthAdj, cap * 3)) {
                if (!seen.add(row.get("principalId") + "|" + row.get("resourceId"))) continue;
                rows.add(row);
                if (rows.size() >= cap) break;
            }
            if (rows.size() >= cap) break;
        }
        rows.sort((a, b) -> rankPrincipalRow(b) - rankPrincipalRow(a));
        if (rows.size() > cap) rows = new ArrayList<>(rows.subList(0, cap));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("resource", resourceQuery);
        out.put("matchedResources", matches.size());
        out.put("principals", rows);
        out.put("count", rows.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "reverse walk of can-access/admin-of/assumes/can-read-secret/can-decrypt/"
                + "contains-sensitive edges (Veza-style who-can-access)");
        return out;
    }

    // ------------------------------------------------------------------
    // 3) accessPaths — forward walk: principal -> ... -> resource
    // ------------------------------------------------------------------

    public Map<String, Object> accessPaths(String fromPrincipal, String toResource, int limit, UUID tenantId) {
        int cap = clamp(limit, 1, 20, 20);
        List<CloudAssetEntity> assets = loadAssets(tenantId);
        Map<UUID, CloudAssetEntity> byId = indexById(assets);
        List<CloudAssetEdgeEntity> edges = scopedEdges(assets, byId);
        Map<UUID, List<CloudAssetEdgeEntity>> outAuthAdj = buildOutAdjacency(edges);

        List<CloudAssetEntity> fromMatches = matchAssets(assets, fromPrincipal, 10);
        List<CloudAssetEntity> toMatches = matchAssets(assets, toResource, 25);
        Set<UUID> targetIds = new LinkedHashSet<>();
        for (CloudAssetEntity a : toMatches) targetIds.add(a.getId());

        List<Map<String, Object>> paths = new ArrayList<>();
        for (CloudAssetEntity from : fromMatches) {
            forwardPathsTo(from, targetIds, outAuthAdj, byId, paths, cap * 4);
            if (paths.size() >= cap * 4) break;
        }
        paths.sort((a, b) -> {
            int hopsA = ((Number) a.get("hops")).intValue();
            int hopsB = ((Number) b.get("hops")).intValue();
            if (hopsA != hopsB) return Integer.compare(hopsA, hopsB);
            return Integer.compare(tierRank((String) b.get("privilegeTier")), tierRank((String) a.get("privilegeTier")));
        });
        if (paths.size() > cap) paths = new ArrayList<>(paths.subList(0, cap));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("from", fromPrincipal);
        out.put("to", toResource);
        out.put("matchedSources", fromMatches.size());
        out.put("matchedTargets", toMatches.size());
        out.put("paths", paths);
        out.put("count", paths.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "forward walk of auth relations, ranked by hops then privilege tier "
                + "(Veza-style access-path query)");
        return out;
    }

    // ------------------------------------------------------------------
    // 4) nhi — non-human identity classification
    // ------------------------------------------------------------------

    public Map<String, Object> nhi(int limit, UUID tenantId) {
        int cap = clamp(limit, 1, 200, 25);
        Set<UUID> referenced = new LinkedHashSet<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            referenced.add(e.getFromAssetId());
            referenced.add(e.getToAssetId());
        }
        List<Map<String, Object>> rows = new ArrayList<>();
        for (CloudAssetEntity identity : ciemEntitlementService.listIdentityAssets(tenantId)) {
            if (!isNhiType(identity.getAssetType()) && !NhiClassifier.isAgentic(identity)) continue;
            Map<String, Object> detail = ciemEntitlementService.entitlementsFor(identity);
            boolean admin = Boolean.TRUE.equals(detail.get("adminEquivalent"));
            boolean unused = isUnused(identity);
            boolean hasEdges = referenced.contains(identity.getId());
            boolean agentic = NhiClassifier.isAgentic(identity);
            boolean ownerless = NhiClassifier.ownerless(identity);
            boolean rotDue = NhiClassifier.rotationOverdue(identity);
            int entitlementCount = ((Number) detail.getOrDefault("entitlementCount", 0)).intValue();
            List<String> owners = NhiClassifier.owners(identity);
            String lifecycle = NhiClassifier.lifecycleStatus(identity, hasEdges);
            int score = NhiClassifier.riskScore(
                    admin, unused, ownerless, !hasEdges, agentic, false,
                    identity.isPublicExposure(), rotDue, entitlementCount);

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("principal", identity.getName());
            row.put("principalId", identity.getId().toString());
            row.put("externalId", identity.getExternalId());
            row.put("provider", identity.getProvider());
            row.put("type", identity.getAssetType());
            row.put("kind", identity.getAssetType());
            row.put("adminEquivalent", admin);
            row.put("unused", unused);
            row.put("lastUsed", lastUsed(identity));
            row.put("owners", owners);
            row.put("ownerless", ownerless);
            row.put("lifecycle", lifecycle);
            row.put("lifecycleStatus", lifecycle);
            row.put("agentic", agentic);
            row.put("rotationOverdue", rotDue);
            row.put("entitlementCount", entitlementCount);
            row.put("riskScore", score);
            row.put("severity", NhiClassifier.severityForScore(score));
            row.put("challenges", NhiClassifier.challengeTags(
                    identity, hasEdges, admin, false, identity.isPublicExposure()));
            row.put("recommendations", NhiClassifier.recommendations(identity, hasEdges, admin));
            rows.add(row);
        }
        rows.sort((a, b) -> Integer.compare(
                ((Number) b.get("riskScore")).intValue(), ((Number) a.get("riskScore")).intValue()));
        if (rows.size() > cap) rows = new ArrayList<>(rows.subList(0, cap));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("principals", rows);
        out.put("identities", rows);
        out.put("count", rows.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "non-human identities (unified classifier): roles/SAs/keys/workload + agentic "
                + "\u00d7 ownership/lifecycle/admin/unused risk");
        return out;
    }

    // ------------------------------------------------------------------
    // 5) queryEntitlements
    // ------------------------------------------------------------------

    public Map<String, Object> queryEntitlements(String action, String resourceContains,
                                                 boolean adminOnly, boolean unusedOnly,
                                                 int limit, UUID tenantId) {
        int cap = clamp(limit, 1, 500, 50);
        List<Map<String, Object>> rows = new ArrayList<>();
        for (CloudAssetEntity identity : ciemEntitlementService.listIdentityAssets(tenantId)) {
            Map<String, Object> detail = ciemEntitlementService.entitlementsFor(identity);
            boolean admin = Boolean.TRUE.equals(detail.get("adminEquivalent"));
            boolean unused = isUnused(identity);
            if (adminOnly && !admin) continue;
            if (unusedOnly && !unused) continue;

            @SuppressWarnings("unchecked")
            List<Map<String, Object>> ents = (List<Map<String, Object>>) detail.getOrDefault("entitlements", List.of());
            for (Map<String, Object> e : ents) {
                String actionVal = String.valueOf(e.getOrDefault("action", ""));
                String resourceVal = String.valueOf(e.getOrDefault("resource", ""));
                if (action != null && !action.isBlank()
                        && !actionVal.toLowerCase(Locale.ROOT).contains(action.toLowerCase(Locale.ROOT))) {
                    continue;
                }
                if (resourceContains != null && !resourceContains.isBlank()
                        && !resourceVal.toLowerCase(Locale.ROOT).contains(resourceContains.toLowerCase(Locale.ROOT))) {
                    continue;
                }
                Map<String, Object> row = new LinkedHashMap<>(e);
                row.put("adminEquivalent", admin);
                row.put("unused", unused);
                rows.add(row);
                if (rows.size() >= cap) break;
            }
            if (rows.size() >= cap) break;
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("entitlements", rows);
        out.put("results", rows);
        out.put("count", rows.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "CIEM entitlement query filtered by action/resource/adminOnly/unusedOnly");
        return out;
    }

    // ------------------------------------------------------------------
    // 6) trusts — cross-account / public / federated
    // ------------------------------------------------------------------

    public Map<String, Object> trusts(int limit, UUID tenantId) {
        int cap = clamp(limit, 1, 200, 25);
        List<CloudAssetEntity> assets = loadAssets(tenantId);
        Map<UUID, CloudAssetEntity> byId = indexById(assets);
        List<CloudAssetEdgeEntity> edges = scopedEdges(assets, byId);

        List<Map<String, Object>> rows = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (CloudAssetEntity identity : ciemEntitlementService.listIdentityAssets(tenantId)) {
            if (rows.size() >= cap) break;
            String metaL = identity.getMetadataJson() == null ? "" : identity.getMetadataJson().toLowerCase(Locale.ROOT);
            boolean assumeRole = metaL.contains("assumerolepolicydocument") || metaL.contains("sts:assumerole");
            boolean externalId = metaL.contains("externalid");
            boolean publicPrincipal = metaL.contains("\"principal\":\"*\"") || metaL.contains("\"aws\":\"*\"")
                    || metaL.contains("\"aws\": \"*\"");
            boolean federated = metaL.contains("federated") || metaL.contains("saml-provider")
                    || metaL.contains("oidc-provider") || metaL.contains("cognito");
            if (!(assumeRole || externalId || publicPrincipal || federated)) continue;
            if (!seen.add(identity.getId().toString())) continue;

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("principal", identity.getName());
            row.put("principalId", identity.getId().toString());
            row.put("provider", identity.getProvider());
            row.put("type", identity.getAssetType());
            row.put("kind", federated ? "federated" : publicPrincipal ? "public-principal"
                    : externalId ? "external-id" : "assume-role");
            row.put("trustedPrincipal", publicPrincipal ? "*" : federated ? "federated-identity-provider"
                    : identity.getAccountId());
            row.put("external", publicPrincipal || federated);
            row.put("severity", publicPrincipal ? "CRITICAL" : "HIGH");
            rows.add(row);
        }
        for (CloudAssetEdgeEntity e : edges) {
            if (rows.size() >= cap) break;
            if (!"assumes".equalsIgnoreCase(e.getRelation())) continue;
            CloudAssetEntity from = byId.get(e.getFromAssetId());
            CloudAssetEntity to = byId.get(e.getToAssetId());
            if (from == null || to == null) continue;
            if (from.getAccountId() == null || to.getAccountId() == null
                    || from.getAccountId().equals(to.getAccountId())) {
                continue;
            }
            if (!seen.add(from.getId() + "|" + to.getId())) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("principal", from.getName());
            row.put("principalId", from.getId().toString());
            row.put("provider", from.getProvider());
            row.put("kind", "cross-account-assume");
            row.put("trustedPrincipal", to.getName());
            row.put("external", true);
            row.put("severity", "HIGH");
            rows.add(row);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("trusts", rows);
        out.put("results", rows);
        out.put("count", rows.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "cross-account/public/federated trust signals from IAM trust-policy metadata + assumes edges");
        return out;
    }

    // ------------------------------------------------------------------
    // 7) dspmAccess — principals reaching a data store (or all)
    // ------------------------------------------------------------------

    public Map<String, Object> dspmAccess(String assetIdOrName, int limit, UUID tenantId) {
        int cap = clamp(limit, 1, 100, 25);
        List<CloudAssetEntity> assets = loadAssets(tenantId);
        Map<UUID, CloudAssetEntity> byId = indexById(assets);
        List<CloudAssetEdgeEntity> edges = scopedEdges(assets, byId);
        Map<UUID, List<CloudAssetEdgeEntity>> inAuthAdj = buildInAdjacency(edges);

        List<CloudAssetEntity> dataStores;
        if (assetIdOrName == null || assetIdOrName.isBlank()) {
            dataStores = new ArrayList<>();
            for (CloudAssetEntity a : assets) {
                if (isDataStoreType(a.getAssetType())) dataStores.add(a);
                if (dataStores.size() >= 25) break;
            }
        } else {
            dataStores = matchAssets(assets, assetIdOrName, 10);
        }

        List<Map<String, Object>> rows = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (CloudAssetEntity ds : dataStores) {
            for (Map<String, Object> row : reversePrincipalsFor(ds, byId, inAuthAdj, cap * 3)) {
                if (!seen.add(row.get("principalId") + "|" + row.get("resourceId"))) continue;
                rows.add(row);
                if (rows.size() >= cap) break;
            }
            if (rows.size() >= cap) break;
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("assetId", assetIdOrName);
        out.put("assetName", dataStores.size() == 1 ? dataStores.get(0).getName() : null);
        out.put("dataStoresChecked", dataStores.size());
        out.put("principals", rows);
        out.put("count", rows.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "DSPM access: principals reaching data stores via can-access/can-read-secret/"
                + "can-decrypt/contains-sensitive edges");
        return out;
    }

    // ------------------------------------------------------------------
    // 8) accessPathIssues — Issues-style ACCESS_PATH rows
    // ------------------------------------------------------------------

    public Map<String, Object> accessPathIssues(int limit, UUID tenantId) {
        int cap = clamp(limit, 1, 500, 50);
        List<CloudAssetEntity> assets = loadAssets(tenantId);
        Map<UUID, CloudAssetEntity> byId = indexById(assets);
        List<CloudAssetEdgeEntity> edges = scopedEdges(assets, byId);
        Map<UUID, List<CloudAssetEdgeEntity>> outAuthAdj = buildOutAdjacency(edges);

        List<Map<String, Object>> issues = new ArrayList<>();
        for (CloudAssetEntity identity : ciemEntitlementService.listIdentityAssets(tenantId)) {
            if (issues.size() >= cap) break;
            Map<String, Object> detail = ciemEntitlementService.entitlementsFor(identity);
            boolean admin = Boolean.TRUE.equals(detail.get("adminEquivalent"));
            boolean unused = isUnused(identity);
            boolean isNhi = isNhiType(identity.getAssetType());
            List<CloudAssetEntity> reach = forwardReachableAssets(identity, outAuthAdj, byId, 4);

            if (admin && isNhi) {
                for (CloudAssetEntity target : reach) {
                    if (target.isPublicExposure() && isDataStoreType(target.getAssetType())) {
                        issues.add(issueRow("CRITICAL",
                                "Admin NHI can reach public data: " + identity.getName() + " \u2192 " + target.getName(),
                                identity, target, "admin-nhi-public-data"));
                        break;
                    }
                }
            }
            if (issues.size() >= cap) break;

            if (admin && unused) {
                issues.add(issueRow("HIGH", "Unused admin identity: " + identity.getName(),
                        identity, null, "unused-admin"));
            }
            if (issues.size() >= cap) break;

            @SuppressWarnings("unchecked")
            List<Map<String, Object>> ents = (List<Map<String, Object>>) detail.getOrDefault("entitlements", List.of());
            boolean wildcardS3 = ents.stream().anyMatch(e -> {
                String act = String.valueOf(e.getOrDefault("action", "")).toLowerCase(Locale.ROOT);
                return act.equals("*") || act.equals("s3:*") || (act.startsWith("s3:") && act.contains("*"));
            });
            if (wildcardS3) {
                for (CloudAssetEntity target : reach) {
                    String t = target.getAssetType() == null ? "" : target.getAssetType().toLowerCase(Locale.ROOT);
                    if (target.isPublicExposure() && t.contains("s3")) {
                        issues.add(issueRow("CRITICAL",
                                "Principal \u2192 public S3 bucket with wildcard action: "
                                        + identity.getName() + " \u2192 " + target.getName(),
                                identity, target, "principal-public-s3-wildcard"));
                        break;
                    }
                }
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("issues", issues);
        out.put("count", issues.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "Issues-style ACCESS_PATH cues: admin-NHI\u2192public-data, unused-admin, "
                + "principal\u2192public-bucket wildcard");
        return out;
    }

    // ------------------------------------------------------------------
    // shared helpers
    // ------------------------------------------------------------------

    private List<CloudAssetEntity> loadAssets(UUID tenantId) {
        return tenantId == null
                ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }

    private static Map<UUID, CloudAssetEntity> indexById(List<CloudAssetEntity> assets) {
        Map<UUID, CloudAssetEntity> byId = new LinkedHashMap<>();
        for (CloudAssetEntity a : assets) byId.put(a.getId(), a);
        return byId;
    }

    private List<CloudAssetEdgeEntity> scopedEdges(List<CloudAssetEntity> assets, Map<UUID, CloudAssetEntity> byId) {
        Set<UUID> ids = byId.isEmpty() ? Set.of() : byId.keySet();
        if (ids.isEmpty()) return List.of();
        List<CloudAssetEdgeEntity> out = new ArrayList<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            if (ids.contains(e.getFromAssetId()) && ids.contains(e.getToAssetId())) out.add(e);
        }
        return out;
    }

    private static Map<UUID, List<CloudAssetEdgeEntity>> buildInAdjacency(List<CloudAssetEdgeEntity> edges) {
        Map<UUID, List<CloudAssetEdgeEntity>> adj = new LinkedHashMap<>();
        for (CloudAssetEdgeEntity e : edges) {
            if (!isAuthRelation(e.getRelation())) continue;
            adj.computeIfAbsent(e.getToAssetId(), k -> new ArrayList<>()).add(e);
        }
        return adj;
    }

    private static Map<UUID, List<CloudAssetEdgeEntity>> buildOutAdjacency(List<CloudAssetEdgeEntity> edges) {
        Map<UUID, List<CloudAssetEdgeEntity>> adj = new LinkedHashMap<>();
        for (CloudAssetEdgeEntity e : edges) {
            if (!isAuthRelation(e.getRelation())) continue;
            adj.computeIfAbsent(e.getFromAssetId(), k -> new ArrayList<>()).add(e);
        }
        return adj;
    }

    /** Best-effort resource/principal matcher: exact id, else name/externalId contains (case-insensitive). */
    private static List<CloudAssetEntity> matchAssets(List<CloudAssetEntity> assets, String query, int cap) {
        if (query == null || query.isBlank()) return List.of();
        String q = query.trim();
        try {
            UUID id = UUID.fromString(q);
            for (CloudAssetEntity a : assets) {
                if (a.getId().equals(id)) return List.of(a);
            }
            return List.of();
        } catch (IllegalArgumentException ignored) {
            // not a UUID — fall through to name/externalId search
        }
        String ql = q.toLowerCase(Locale.ROOT);
        List<CloudAssetEntity> out = new ArrayList<>();
        for (CloudAssetEntity a : assets) {
            boolean nameHit = a.getName() != null && a.getName().toLowerCase(Locale.ROOT).contains(ql);
            boolean extHit = a.getExternalId() != null && a.getExternalId().toLowerCase(Locale.ROOT).contains(ql);
            if (nameHit || extHit) {
                out.add(a);
                if (out.size() >= cap) break;
            }
        }
        return out;
    }

    /**
     * Reverse BFS from {@code resource} across inbound auth edges, recording every identity-typed
     * node reached (Wiz/Veza "who can access this resource" walk). Continues past the first
     * identity hit so upstream identities (e.g. a role assumed by another role) are also found.
     */
    private List<Map<String, Object>> reversePrincipalsFor(CloudAssetEntity resource,
                                                            Map<UUID, CloudAssetEntity> byId,
                                                            Map<UUID, List<CloudAssetEdgeEntity>> inAuthAdj,
                                                            int capRows) {
        record State(UUID id, List<String> relPath, List<UUID> nodePath, int depth) {}
        List<Map<String, Object>> out = new ArrayList<>();
        Set<UUID> visited = new LinkedHashSet<>();
        Set<UUID> recorded = new LinkedHashSet<>();
        visited.add(resource.getId());
        Queue<State> q = new ArrayDeque<>();
        q.add(new State(resource.getId(), List.of(), List.of(resource.getId()), 0));

        while (!q.isEmpty() && out.size() < capRows) {
            State s = q.poll();
            if (s.depth() > 0) {
                CloudAssetEntity node = byId.get(s.id());
                if (node != null && CiemEntitlementService.isIdentityType(node.getAssetType())
                        && recorded.add(node.getId())) {
                    out.add(principalRow(node, resource, s.relPath(), s.nodePath(), byId));
                }
            }
            if (s.depth() >= 5) continue;
            for (CloudAssetEdgeEntity e : inAuthAdj.getOrDefault(s.id(), List.of())) {
                UUID prev = e.getFromAssetId();
                if (!visited.add(prev)) continue;
                List<String> relPath = new ArrayList<>(s.relPath());
                relPath.add(e.getRelation());
                List<UUID> nodePath = new ArrayList<>(s.nodePath());
                nodePath.add(prev);
                q.add(new State(prev, relPath, nodePath, s.depth() + 1));
            }
        }
        return out;
    }

    private Map<String, Object> principalRow(CloudAssetEntity identity, CloudAssetEntity resource,
                                             List<String> relPathBackward, List<UUID> nodePathBackward,
                                             Map<UUID, CloudAssetEntity> byId) {
        List<String> relForward = new ArrayList<>(relPathBackward);
        Collections.reverse(relForward);
        List<UUID> nodeForward = new ArrayList<>(nodePathBackward);
        Collections.reverse(nodeForward);

        List<String> path = new ArrayList<>();
        for (int i = 0; i < nodeForward.size(); i++) {
            CloudAssetEntity a = byId.get(nodeForward.get(i));
            path.add(a == null ? "?" : label(a));
            if (i < relForward.size()) path.add(relForward.get(i));
        }
        String tier = privilegeTier(relForward);

        Map<String, Object> row = new LinkedHashMap<>();
        row.put("principal", identity.getName());
        row.put("principalId", identity.getId().toString());
        row.put("externalId", identity.getExternalId());
        row.put("provider", identity.getProvider());
        row.put("resource", resource.getName());
        row.put("resourceId", resource.getId().toString());
        row.put("hops", relForward.size());
        row.put("path", path);
        row.put("relations", relForward);
        row.put("privilegeTier", tier);
        row.put("privilege", tier);
        return row;
    }

    private static int rankPrincipalRow(Map<String, Object> row) {
        int hops = ((Number) row.getOrDefault("hops", 0)).intValue();
        int tier = tierRank((String) row.get("privilegeTier"));
        return tier * 1000 - hops;
    }

    /**
     * Forward BFS from {@code from} across outbound auth edges toward any node in
     * {@code targetIds}, capturing hop-detail evidence (Wiz-style {@code kind}/{@code edge}/
     * {@code asset} rows, same shape as {@link AttackPathRankerService}/{@link PathToxicComboService}).
     */
    private void forwardPathsTo(CloudAssetEntity from, Set<UUID> targetIds,
                                Map<UUID, List<CloudAssetEdgeEntity>> outAuthAdj,
                                Map<UUID, CloudAssetEntity> byId,
                                List<Map<String, Object>> out, int capRows) {
        record State(UUID id, List<String> relations, List<UUID> nodeOrder, Set<UUID> visited, int depth) {}
        Queue<State> q = new ArrayDeque<>();
        q.add(new State(from.getId(), List.of(), List.of(from.getId()), Set.of(from.getId()), 0));

        while (!q.isEmpty() && out.size() < capRows) {
            State s = q.poll();
            if (s.depth() > 0 && targetIds.contains(s.id())) {
                out.add(pathRow(from, s.relations(), s.nodeOrder(), byId));
            }
            if (s.depth() >= 5) continue;
            for (CloudAssetEdgeEntity e : outAuthAdj.getOrDefault(s.id(), List.of())) {
                UUID next = e.getToAssetId();
                if (s.visited().contains(next)) continue;
                List<String> relations = new ArrayList<>(s.relations());
                relations.add(e.getRelation());
                List<UUID> nodeOrder = new ArrayList<>(s.nodeOrder());
                nodeOrder.add(next);
                Set<UUID> visited = new LinkedHashSet<>(s.visited());
                visited.add(next);
                q.add(new State(next, relations, nodeOrder, visited, s.depth() + 1));
            }
        }
    }

    private Map<String, Object> pathRow(CloudAssetEntity from, List<String> relations, List<UUID> nodeOrder,
                                        Map<UUID, CloudAssetEntity> byId) {
        List<Map<String, Object>> hopDetails = new ArrayList<>();
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("kind", "entry");
        entry.put("label", label(from));
        hopDetails.add(entry);

        List<String> orderedPath = new ArrayList<>();
        for (int i = 0; i < nodeOrder.size(); i++) {
            if (i > 0 && i - 1 < relations.size()) {
                Map<String, Object> edgeRow = new LinkedHashMap<>();
                edgeRow.put("kind", "edge");
                edgeRow.put("relation", relations.get(i - 1));
                hopDetails.add(edgeRow);
                orderedPath.add(relations.get(i - 1));
            }
            CloudAssetEntity a = byId.get(nodeOrder.get(i));
            Map<String, Object> node = new LinkedHashMap<>();
            node.put("kind", "asset");
            node.put("assetId", nodeOrder.get(i).toString());
            node.put("label", a == null ? null : label(a));
            node.put("name", a == null ? null : a.getName());
            node.put("type", a == null ? null : a.getAssetType());
            hopDetails.add(node);
            orderedPath.add(a == null ? "?" : label(a));
        }
        String tier = privilegeTier(relations);

        Map<String, Object> row = new LinkedHashMap<>();
        row.put("from", from.getName());
        row.put("fromId", from.getId().toString());
        CloudAssetEntity target = byId.get(nodeOrder.get(nodeOrder.size() - 1));
        row.put("to", target == null ? null : target.getName());
        row.put("toId", target == null ? null : target.getId().toString());
        row.put("hops", relations.size());
        row.put("path", orderedPath);
        row.put("hopDetails", hopDetails);
        row.put("relations", relations);
        row.put("privilegeTier", tier);
        row.put("privilege", tier);
        return row;
    }

    private List<CloudAssetEntity> forwardReachableAssets(CloudAssetEntity from,
                                                           Map<UUID, List<CloudAssetEdgeEntity>> outAuthAdj,
                                                           Map<UUID, CloudAssetEntity> byId, int maxDepth) {
        List<CloudAssetEntity> out = new ArrayList<>();
        Set<UUID> visited = new LinkedHashSet<>();
        visited.add(from.getId());
        Queue<Map.Entry<UUID, Integer>> q = new ArrayDeque<>();
        q.add(Map.entry(from.getId(), 0));
        while (!q.isEmpty()) {
            var e = q.poll();
            if (e.getValue() >= maxDepth) continue;
            for (CloudAssetEdgeEntity edge : outAuthAdj.getOrDefault(e.getKey(), List.of())) {
                UUID next = edge.getToAssetId();
                if (!visited.add(next)) continue;
                CloudAssetEntity a = byId.get(next);
                if (a != null) out.add(a);
                q.add(Map.entry(next, e.getValue() + 1));
                if (out.size() >= 50) return out;
            }
        }
        return out;
    }

    private static Map<String, Object> issueRow(String severity, String title, CloudAssetEntity principal,
                                                CloudAssetEntity resource, String stableKey) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("type", "ACCESS_PATH");
        row.put("category", "ACCESS_PATH");
        row.put("severity", severity);
        row.put("title", title);
        row.put("principal", principal.getName());
        row.put("principalId", principal.getId().toString());
        row.put("resource", resource == null ? null : resource.getName());
        row.put("resourceId", resource == null ? null : resource.getId().toString());
        row.put("assetId", (resource == null ? principal : resource).getId().toString());
        List<String> owners = AttackPathRankerService.ownersFromTags(principal.getTagsJson());
        row.put("owners", owners);
        row.put("assignee", owners.isEmpty() ? null : owners.get(0));
        row.put("fingerprint", "access-path|" + stableKey + "|" + principal.getId()
                + (resource == null ? "" : "|" + resource.getId()));
        return row;
    }

    private boolean isAdminEquivalent(CloudAssetEntity identity) {
        Map<String, Object> detail = ciemEntitlementService.entitlementsFor(identity);
        return Boolean.TRUE.equals(detail.get("adminEquivalent"));
    }

    private static boolean isUnused(CloudAssetEntity identity) {
        return NhiClassifier.isUnused(identity);
    }

    private static String lastUsed(CloudAssetEntity identity) {
        return NhiClassifier.lastUsed(identity);
    }

    /** admin > write > read (Veza-style privilege tiering from the relations crossed on a path). */
    static String privilegeTier(List<String> relations) {
        boolean admin = relations.stream().anyMatch(r -> r != null && r.toLowerCase(Locale.ROOT).contains("admin"));
        if (admin) return "admin";
        boolean write = relations.stream().anyMatch(r -> {
            if (r == null) return false;
            String rl = r.toLowerCase(Locale.ROOT);
            return rl.contains("can-access") || rl.contains("can-decrypt") || rl.equals("assumes") || rl.contains("grants");
        });
        if (write) return "write";
        return "read";
    }

    private static int tierRank(String tier) {
        if ("admin".equals(tier)) return 2;
        if ("write".equals(tier)) return 1;
        return 0;
    }

    static boolean isAuthRelation(String rel) {
        if (rel == null) return false;
        String r = rel.toLowerCase(Locale.ROOT);
        return r.equals("assumes") || r.contains("can-access") || r.contains("admin")
                || r.equals("can-read-secret") || r.equals("can-decrypt") || r.equals("contains-sensitive")
                || r.contains("grants") || r.contains("member-of");
    }

    static boolean isDataStoreType(String type) {
        if (type == null) return false;
        String t = type.toLowerCase(Locale.ROOT);
        if (DATA_TYPE_HINTS.contains(t)) return true;
        for (String hint : DATA_TYPE_HINTS) {
            if (t.contains(hint)) return true;
        }
        return false;
    }

    static boolean isNhiType(String type) {
        return NhiClassifier.isNhiType(type);
    }

    private static String label(CloudAssetEntity a) {
        return (a.getAssetType() == null ? "?" : a.getAssetType()) + ":" + a.getName();
    }

    private static int clamp(int value, int min, int max, int fallback) {
        int v = value <= 0 ? fallback : value;
        return Math.max(min, Math.min(v, max));
    }
}
