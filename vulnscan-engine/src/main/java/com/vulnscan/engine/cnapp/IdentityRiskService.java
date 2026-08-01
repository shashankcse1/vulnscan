package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrSyncedAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.EdrSyncedAssetRepository;
import com.vulnscan.engine.ciem.CiemEntitlementService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Falcon Identity-inspired risk cues over CIEM inventory + synced console roles.
 * Not Falcon Identity Protection / ITDR product — control-plane scoring only.
 */
@Service
public class IdentityRiskService {

    private static final Pattern LAST_USED = Pattern.compile("\"lastUsed\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern ADMIN_ROLE = Pattern.compile("(?i)(admin|owner|organization.?admin|global.?admin)");

    private final CloudAssetEdgeRepository edgeRepository;
    private final CiemEntitlementService ciemEntitlementService;
    private final EdrSyncedAssetRepository syncedAssetRepository;

    public IdentityRiskService(CloudAssetEdgeRepository edgeRepository,
                               CiemEntitlementService ciemEntitlementService,
                               EdrSyncedAssetRepository syncedAssetRepository) {
        this.edgeRepository = edgeRepository;
        this.ciemEntitlementService = ciemEntitlementService;
        this.syncedAssetRepository = syncedAssetRepository;
    }

    public Map<String, Object> risk(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 50));
        List<CloudAssetEntity> identities = ciemEntitlementService.listIdentityAssets(tenantId);
        Map<UUID, Integer> edgeCounts = new LinkedHashMap<>();
        Map<UUID, Boolean> adminEdges = new LinkedHashMap<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            String rel = e.getRelation() == null ? "" : e.getRelation().toLowerCase(Locale.ROOT);
            if (!(rel.contains("can-access") || rel.contains("admin-of") || rel.contains("assumes"))) continue;
            edgeCounts.merge(e.getFromAssetId(), 1, Integer::sum);
            if (rel.contains("admin")) adminEdges.put(e.getFromAssetId(), true);
        }

        int adminCount = 0;
        int unusedAdmin = 0;
        int nhiAdmin = 0;
        List<Map<String, Object>> ranked = new ArrayList<>();

        for (CloudAssetEntity id : identities) {
            boolean admin = adminEdges.getOrDefault(id.getId(), false) || isAdminNamed(id);
            boolean unused = isUnused(id);
            boolean nhi = isNhi(id.getAssetType());
            if (admin) adminCount++;
            if (admin && unused) unusedAdmin++;
            if (admin && nhi) nhiAdmin++;
            int entitlementFanout = edgeCounts.getOrDefault(id.getId(), 0);
            int score = (admin ? 40 : 10) + (unused && admin ? 25 : 0) + (nhi && admin ? 20 : 0)
                    + Math.min(20, entitlementFanout * 2) + (id.isPublicExposure() ? 15 : 0);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("assetId", id.getId().toString());
            row.put("name", id.getName());
            row.put("type", id.getAssetType());
            row.put("provider", id.getProvider());
            row.put("adminEquivalent", admin);
            row.put("unused", unused);
            row.put("nhi", nhi);
            row.put("entitlementFanout", entitlementFanout);
            row.put("public", id.isPublicExposure());
            row.put("identityRisk", Math.min(100, score));
            row.put("severity", score >= 70 ? "CRITICAL" : score >= 45 ? "HIGH" : "MEDIUM");
            row.put("reasons", reasons(admin, unused, nhi, entitlementFanout));
            ranked.add(row);
        }

        // Falcon console user-role cues from deep sync (when present)
        int consoleAdminRoles = 0;
        try {
            for (EdrSyncedAssetEntity sa : syncedAssetRepository.findAll()) {
                String kind = sa.getKind() == null ? "" : sa.getKind().toLowerCase(Locale.ROOT);
                String name = sa.getName() == null ? "" : sa.getName();
                String meta = sa.getMetadataJson() == null ? "" : sa.getMetadataJson();
                if (!(kind.contains("role") || kind.contains("user") || kind.contains("identity"))) continue;
                if (!ADMIN_ROLE.matcher(name + " " + meta).find()) continue;
                consoleAdminRoles++;
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("assetId", sa.getId().toString());
                row.put("name", name);
                row.put("type", kind);
                row.put("provider", sa.getProvider());
                row.put("adminEquivalent", true);
                row.put("unused", false);
                row.put("nhi", false);
                row.put("entitlementFanout", 0);
                row.put("public", false);
                row.put("identityRisk", 75);
                row.put("severity", "HIGH");
                row.put("reasons", List.of("EDR console admin-equivalent role"));
                row.put("source", "EDR_SYNCED");
                ranked.add(row);
            }
        } catch (Exception ignored) {
            // synced assets optional / schema variants
        }

        ranked.sort((a, b) -> Integer.compare(
                ((Number) b.get("identityRisk")).intValue(),
                ((Number) a.get("identityRisk")).intValue()));
        if (ranked.size() > cap) ranked = new ArrayList<>(ranked.subList(0, cap));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("principals", identities.size());
        out.put("adminEquivalent", adminCount);
        out.put("unusedAdmin", unusedAdmin);
        out.put("nhiAdmin", nhiAdmin);
        out.put("consoleAdminRoles", consoleAdminRoles);
        out.put("identities", ranked);
        out.put("count", ranked.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "Identity risk over CIEM principals + optional EDR console roles (not Falcon Identity)");
        return out;
    }

    private static List<String> reasons(boolean admin, boolean unused, boolean nhi, int fanout) {
        List<String> r = new ArrayList<>();
        if (admin) r.add("admin-equivalent");
        if (unused && admin) r.add("unused-admin");
        if (nhi) r.add("non-human-identity");
        if (fanout >= 5) r.add("high-entitlement-fanout");
        if (r.isEmpty()) r.add("identity");
        return r;
    }

    private static boolean isAdminNamed(CloudAssetEntity a) {
        String blob = ((a.getName() == null ? "" : a.getName()) + " "
                + (a.getTagsJson() == null ? "" : a.getTagsJson()) + " "
                + (a.getMetadataJson() == null ? "" : a.getMetadataJson()));
        return ADMIN_ROLE.matcher(blob).find()
                || blob.toLowerCase(Locale.ROOT).contains("administratoraccess");
    }

    private static boolean isNhi(String type) {
        if (type == null) return false;
        String t = type.toLowerCase(Locale.ROOT);
        return t.contains("service-account") || t.contains("iam-role") || t.contains("managed-identity")
                || t.contains("lambda") || t.contains("irsa") || t.contains("access-key");
    }

    private static boolean isUnused(CloudAssetEntity a) {
        String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson();
        Matcher m = LAST_USED.matcher(meta);
        if (!m.find()) return meta.toLowerCase(Locale.ROOT).contains("\"unused\":true");
        String v = m.group(1).toLowerCase(Locale.ROOT);
        return v.contains("never") || v.contains("null") || v.equals("n/a");
    }
}
