package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.tenant.TenantScope;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/** Shared helpers for Wave 19 Forty Pack cue endpoints. */
final class FortyPackSupport {

    private FortyPackSupport() {}

    static int cap(int limit) {
        return CnappQueryLimits.clamp(limit);
    }

    static String tid(UUID tenantId) {
        return tenantId == null ? null : tenantId.toString();
    }

    static Map<String, Object> out(List<Map<String, Object>> items, UUID tenantId, String cue) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("items", items);
        m.put("count", items.size());
        m.put("tenantId", tid(tenantId));
        m.put("cue", cue);
        return m;
    }

    static Map<String, Object> baseAsset(CloudAssetEntity a) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("assetId", a.getId().toString());
        row.put("name", a.getName());
        row.put("type", a.getAssetType());
        row.put("provider", a.getProvider());
        row.put("accountId", a.getAccountId());
        row.put("region", a.getRegion());
        row.put("public", a.isPublicExposure());
        row.put("criticality", a.getCriticality());
        return row;
    }

    static Map<String, Object> baseFinding(FindingEntity f) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("findingId", f.getId().toString());
        row.put("title", f.getTitle());
        row.put("severity", f.getSeverity() == null ? "UNKNOWN" : f.getSeverity().name());
        row.put("category", f.getCategory() == null ? null : f.getCategory().name());
        row.put("status", f.getStatus() == null ? null : f.getStatus().name());
        row.put("kev", f.isKev());
        row.put("riskScore", f.getRiskScore());
        row.put("assignee", f.getAssignee());
        row.put("cveId", f.getCveId());
        row.put("packageName", f.getPackageName());
        return row;
    }

    static String blob(CloudAssetEntity a) {
        return ((a.getMetadataJson() == null ? "" : a.getMetadataJson()) + " "
                + (a.getTagsJson() == null ? "" : a.getTagsJson()) + " "
                + (a.getName() == null ? "" : a.getName()) + " "
                + (a.getAssetType() == null ? "" : a.getAssetType())).toLowerCase(Locale.ROOT);
    }

    static String fblob(FindingEntity f) {
        return ((f.getTitle() == null ? "" : f.getTitle()) + " "
                + (f.getSubCategory() == null ? "" : f.getSubCategory()) + " "
                + (f.getLocation() == null ? "" : f.getLocation()) + " "
                + (f.getComplianceTags() == null ? "" : f.getComplianceTags()) + " "
                + (f.getRemediation() == null ? "" : f.getRemediation())).toLowerCase(Locale.ROOT);
    }

    static boolean typeHas(CloudAssetEntity a, String... needles) {
        String t = a.getAssetType() == null ? "" : a.getAssetType().toLowerCase(Locale.ROOT);
        String n = a.getName() == null ? "" : a.getName().toLowerCase(Locale.ROOT);
        for (String x : needles) {
            if (t.contains(x) || n.contains(x)) return true;
        }
        return false;
    }

    static boolean metaHas(CloudAssetEntity a, String... needles) {
        String b = blob(a);
        for (String x : needles) {
            if (b.contains(x.toLowerCase(Locale.ROOT))) return true;
        }
        return false;
    }

    static UUID scope(UUID tenantId) {
        return TenantScope.normalize(tenantId);
    }
}
