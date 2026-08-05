package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.ciem.CiemEntitlementService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * NHI governance control-plane: enriched catalog + open-challenge rollup over inventory
 * CIEM edges. Addresses industry gaps (ownership, lifecycle/rotation, standing privilege,
 * agentic AI, third-party trust, blast radius) as heuristics — not live IdP/PAM/vault.
 */
@Service
public class NhiGovernanceService {

    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;
    private final CiemEntitlementService ciemEntitlementService;

    public NhiGovernanceService(CloudAssetRepository assetRepository,
                                CloudAssetEdgeRepository edgeRepository,
                                CiemEntitlementService ciemEntitlementService) {
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
        this.ciemEntitlementService = ciemEntitlementService;
    }

    /**
     * Enriched NHI catalog with ownership, lifecycle, agentic flags, challenge tags,
     * unified risk score, and remediation recommendations.
     */
    public Map<String, Object> governance(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 200));
        List<CloudAssetEntity> assets = loadAssets(tenantId);
        Map<UUID, CloudAssetEntity> byId = index(assets);
        List<CloudAssetEdgeEntity> edges = scopedEdges(assets, byId);
        Set<UUID> referenced = referencedIds(edges);
        Map<UUID, Integer> outFanout = outFanout(edges);
        Set<UUID> externalTrustIds = externalTrustPrincipals(edges, byId);
        Set<UUID> blastIds = blastRadiusPrincipals(edges, byId);

        List<Map<String, Object>> rows = new ArrayList<>();
        int ownerless = 0;
        int unused = 0;
        int orphaned = 0;
        int agentic = 0;
        int rotationDue = 0;
        int adminStanding = 0;
        int thirdParty = 0;

        for (CloudAssetEntity identity : ciemEntitlementService.listIdentityAssets(tenantId)) {
            if (!NhiClassifier.isNhiType(identity.getAssetType()) && !NhiClassifier.isAgentic(identity)) {
                continue;
            }
            Map<String, Object> detail = ciemEntitlementService.entitlementsFor(identity);
            boolean admin = Boolean.TRUE.equals(detail.get("adminEquivalent"));
            boolean isUnused = NhiClassifier.isUnused(identity);
            boolean hasEdges = referenced.contains(identity.getId());
            boolean noEdges = !hasEdges;
            boolean isAgentic = NhiClassifier.isAgentic(identity);
            boolean isOwnerless = NhiClassifier.ownerless(identity);
            boolean rotDue = NhiClassifier.rotationOverdue(identity);
            boolean external = externalTrustIds.contains(identity.getId());
            boolean blast = blastIds.contains(identity.getId()) || identity.isPublicExposure();
            int entitlementCount = ((Number) detail.getOrDefault("entitlementCount", 0)).intValue();
            int fanout = outFanout.getOrDefault(identity.getId(), entitlementCount);
            List<String> owners = NhiClassifier.owners(identity);
            String lifecycle = NhiClassifier.lifecycleStatus(identity, hasEdges);
            List<String> challenges = NhiClassifier.challengeTags(
                    identity, hasEdges, admin, external, blast);
            int score = NhiClassifier.riskScore(
                    admin, isUnused, isOwnerless, noEdges, isAgentic, external, blast, rotDue, fanout);

            if (isOwnerless) ownerless++;
            if (isUnused) unused++;
            if ("ORPHANED".equals(lifecycle)) orphaned++;
            if (isAgentic) agentic++;
            if (rotDue) rotationDue++;
            if (admin) adminStanding++;
            if (external) thirdParty++;

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("principal", identity.getName());
            row.put("principalId", identity.getId().toString());
            row.put("assetId", identity.getId().toString());
            row.put("externalId", identity.getExternalId());
            row.put("provider", identity.getProvider());
            row.put("accountId", identity.getAccountId());
            row.put("type", identity.getAssetType());
            row.put("kind", identity.getAssetType());
            row.put("adminEquivalent", admin);
            row.put("unused", isUnused);
            row.put("lastUsed", NhiClassifier.lastUsed(identity));
            row.put("owners", owners);
            row.put("ownerless", isOwnerless);
            row.put("assignee", owners.isEmpty() ? null : owners.get(0));
            row.put("lifecycle", lifecycle);
            row.put("lifecycleStatus", lifecycle);
            row.put("agentic", isAgentic);
            row.put("rotationOverdue", rotDue);
            row.put("credentialAgeDays", NhiClassifier.credentialAgeDays(identity));
            row.put("noGraphEdges", noEdges);
            row.put("externalTrust", external);
            row.put("blastRadius", blast);
            row.put("entitlementCount", entitlementCount);
            row.put("entitlementFanout", fanout);
            row.put("challenges", challenges);
            row.put("challengeTags", challenges);
            row.put("recommendations", NhiClassifier.recommendations(identity, hasEdges, admin));
            row.put("riskScore", score);
            row.put("severity", NhiClassifier.severityForScore(score));
            rows.add(row);
        }

        rows.sort((a, b) -> Integer.compare(
                ((Number) b.get("riskScore")).intValue(),
                ((Number) a.get("riskScore")).intValue()));
        int total = rows.size();
        if (rows.size() > cap) rows = new ArrayList<>(rows.subList(0, cap));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("principals", rows);
        out.put("identities", rows);
        out.put("nhi", total);
        out.put("nhiCount", total);
        out.put("count", rows.size());
        out.put("ownerless", ownerless);
        out.put("unused", unused);
        out.put("orphaned", orphaned);
        out.put("agentic", agentic);
        out.put("rotationOverdue", rotationDue);
        out.put("adminStanding", adminStanding);
        out.put("thirdPartyTrust", thirdParty);
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "NHI governance catalog: ownership + lifecycle + agentic + standing privilege "
                + "+ trust/blast cues over inventory CIEM edges (not live IdP/PAM)");
        return out;
    }

    /**
     * Open industry-style NHI challenges still present in this tenant's inventory,
     * ranked by affected count. {@code open=true} when count &gt; 0.
     */
    public Map<String, Object> openChallenges(UUID tenantId) {
        Map<String, Object> gov = governance(500, tenantId);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> principals = (List<Map<String, Object>>) gov.get("principals");

        int ownership = ((Number) gov.getOrDefault("ownerless", 0)).intValue();
        int lifecycle = ((Number) gov.getOrDefault("orphaned", 0)).intValue()
                + ((Number) gov.getOrDefault("unused", 0)).intValue();
        // unused may overlap orphaned — recount distinct LIFECYCLE_GAP
        int lifecycleDistinct = 0;
        int standing = ((Number) gov.getOrDefault("adminStanding", 0)).intValue();
        int agentic = ((Number) gov.getOrDefault("agentic", 0)).intValue();
        int rotation = ((Number) gov.getOrDefault("rotationOverdue", 0)).intValue();
        int thirdParty = ((Number) gov.getOrDefault("thirdPartyTrust", 0)).intValue();
        int blast = 0;
        for (Map<String, Object> p : principals) {
            @SuppressWarnings("unchecked")
            List<String> tags = (List<String>) p.getOrDefault("challenges", List.of());
            if (tags.contains("LIFECYCLE_GAP")) lifecycleDistinct++;
            if (Boolean.TRUE.equals(p.get("blastRadius"))) blast++;
        }
        if (lifecycleDistinct > 0) lifecycle = lifecycleDistinct;

        List<Map<String, Object>> challenges = new ArrayList<>();
        challenges.add(challenge("OWNERSHIP_GAP", "Inventory & ownership",
                "NHIs without owner/team tags — no accountable human for review or offboarding",
                ownership, "Assign owner tags via POST /inventory/assets/{id}/owners or cloud tags"));
        challenges.add(challenge("LIFECYCLE_GAP", "Lifecycle (unused / orphaned)",
                "Unused or edge-less NHIs that should be disabled or deleted",
                lifecycle, "GET /cnapp/identity/orphaned and burn-down unused entitlements"));
        challenges.add(challenge("ROTATION_GAP", "Credential rotation",
                "Long-lived keys/certs (age ≥ " + NhiClassifier.ROTATION_STALE_DAYS
                        + " days) or explicit rotationDue metadata",
                rotation, "Rotate credentials; prefer short-lived workload identity (IRSA/SPIFFE)"));
        challenges.add(challenge("STANDING_PRIVILEGE", "Standing privilege",
                "Admin-equivalent NHIs with standing access (not JIT)",
                standing, "GET /cnapp/identity/standing-vs-jit; reduce to least privilege"));
        challenges.add(challenge("AGENTIC_AI", "Agentic AI identities",
                "AI agents / bots / OAuth apps / CI automation identities needing scoped tools+data",
                agentic, "Scope agent permissions; short-lived tokens; correlate with AI-SPM assets"));
        challenges.add(challenge("THIRD_PARTY_TRUST", "Cross-account / third-party trust",
                "NHIs involved in external/federated/cross-account assume edges",
                thirdParty, "GET /cnapp/ciem/trusts and /cnapp/identity/cross-account"));
        challenges.add(challenge("BLAST_RADIUS", "Sensitive / public blast radius",
                "NHIs that reach public or sensitive data stores via auth edges",
                blast, "GET /cnapp/access/issues and /cnapp/dspm/access"));

        challenges.sort((a, b) -> Integer.compare(
                ((Number) b.get("count")).intValue(), ((Number) a.get("count")).intValue()));

        int openCount = 0;
        for (Map<String, Object> c : challenges) {
            if (Boolean.TRUE.equals(c.get("open"))) openCount++;
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("challenges", challenges);
        out.put("openCount", openCount);
        out.put("totalChallenges", challenges.size());
        out.put("nhiCount", gov.get("nhiCount"));
        out.put("topRisk", principals.isEmpty() ? null : principals.get(0));
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "Open NHI challenges still present in inventory — control-plane heuristics, "
                + "not a solved governance program or live IdP");
        return out;
    }

    private static Map<String, Object> challenge(String id, String title, String description,
                                                 int count, String nextStep) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", id);
        row.put("title", title);
        row.put("description", description);
        row.put("count", count);
        row.put("open", count > 0);
        row.put("severity", count >= 10 ? "CRITICAL" : count >= 3 ? "HIGH" : count > 0 ? "MEDIUM" : "LOW");
        row.put("nextStep", nextStep);
        return row;
    }

    private List<CloudAssetEntity> loadAssets(UUID tenantId) {
        return tenantId == null ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }

    private static Map<UUID, CloudAssetEntity> index(List<CloudAssetEntity> assets) {
        Map<UUID, CloudAssetEntity> byId = new LinkedHashMap<>();
        for (CloudAssetEntity a : assets) byId.put(a.getId(), a);
        return byId;
    }

    private List<CloudAssetEdgeEntity> scopedEdges(List<CloudAssetEntity> assets,
                                                   Map<UUID, CloudAssetEntity> byId) {
        Set<UUID> ids = byId.keySet();
        List<CloudAssetEdgeEntity> out = new ArrayList<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            if (ids.contains(e.getFromAssetId()) && ids.contains(e.getToAssetId())) {
                out.add(e);
            }
        }
        // when tenant filter emptied ids but edges exist in single-tenant demos, fall back
        if (out.isEmpty() && !assets.isEmpty()) {
            for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
                if (byId.containsKey(e.getFromAssetId()) || byId.containsKey(e.getToAssetId())) {
                    out.add(e);
                }
            }
        }
        return out;
    }

    private static Set<UUID> referencedIds(List<CloudAssetEdgeEntity> edges) {
        Set<UUID> ids = new LinkedHashSet<>();
        for (CloudAssetEdgeEntity e : edges) {
            ids.add(e.getFromAssetId());
            ids.add(e.getToAssetId());
        }
        return ids;
    }

    private static Map<UUID, Integer> outFanout(List<CloudAssetEdgeEntity> edges) {
        Map<UUID, Integer> fanout = new LinkedHashMap<>();
        for (CloudAssetEdgeEntity e : edges) {
            if (!AccessGraphService.isAuthRelation(e.getRelation())) continue;
            fanout.merge(e.getFromAssetId(), 1, Integer::sum);
        }
        return fanout;
    }

    private static Set<UUID> externalTrustPrincipals(List<CloudAssetEdgeEntity> edges,
                                                     Map<UUID, CloudAssetEntity> byId) {
        Set<UUID> out = new LinkedHashSet<>();
        for (CloudAssetEdgeEntity e : edges) {
            String rel = e.getRelation() == null ? "" : e.getRelation().toLowerCase(Locale.ROOT);
            CloudAssetEntity from = byId.get(e.getFromAssetId());
            CloudAssetEntity to = byId.get(e.getToAssetId());
            if (from == null || to == null) continue;
            boolean crossAccount = from.getAccountId() != null && to.getAccountId() != null
                    && !from.getAccountId().equals(to.getAccountId());
            boolean trustRel = rel.contains("assume") || rel.contains("trust") || rel.contains("federat");
            if (crossAccount || trustRel) {
                if (NhiClassifier.isNhiType(from.getAssetType()) || NhiClassifier.isAgentic(from)) {
                    out.add(from.getId());
                }
                if (NhiClassifier.isNhiType(to.getAssetType()) || NhiClassifier.isAgentic(to)) {
                    out.add(to.getId());
                }
            }
            String meta = (from.getMetadataJson() == null ? "" : from.getMetadataJson())
                    + (to.getMetadataJson() == null ? "" : to.getMetadataJson());
            String lower = meta.toLowerCase(Locale.ROOT);
            if (lower.contains("externalid") || lower.contains("federated")
                    || lower.contains("\"principal\":\"*\"")) {
                out.add(from.getId());
                out.add(to.getId());
            }
        }
        return out;
    }

    private static Set<UUID> blastRadiusPrincipals(List<CloudAssetEdgeEntity> edges,
                                                   Map<UUID, CloudAssetEntity> byId) {
        Set<UUID> out = new LinkedHashSet<>();
        for (CloudAssetEdgeEntity e : edges) {
            if (!AccessGraphService.isAuthRelation(e.getRelation())) continue;
            CloudAssetEntity to = byId.get(e.getToAssetId());
            if (to == null) continue;
            boolean sensitive = to.isPublicExposure()
                    || AccessGraphService.isDataStoreType(to.getAssetType());
            String tags = to.getTagsJson() == null ? "" : to.getTagsJson().toLowerCase(Locale.ROOT);
            if (tags.contains("pii") || tags.contains("secret") || tags.contains("sensitive")) {
                sensitive = true;
            }
            if (sensitive) out.add(e.getFromAssetId());
        }
        return out;
    }
}
