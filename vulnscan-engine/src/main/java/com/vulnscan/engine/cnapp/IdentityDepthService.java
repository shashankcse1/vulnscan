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
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Wave 9 — Identity depth (SoD conflicts, standing vs JIT admin cues, access-review CSV,
 * trust-path viz). Control-plane heuristics over inventory/CIEM — not Falcon Identity Protection
 * or a live IdP SoD engine.
 */
@Service
public class IdentityDepthService {

    private static final Pattern LAST_USED = Pattern.compile("\"lastUsed\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern TEMP_HINT = Pattern.compile(
            "(?i)(jit|just[-_]?in[-_]?time|temporary|break[-_]?glass|time[-_]?bound|expires|ttl)");

    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;
    private final CiemEntitlementService ciemEntitlementService;

    public IdentityDepthService(CloudAssetRepository assetRepository,
                                CloudAssetEdgeRepository edgeRepository,
                                CiemEntitlementService ciemEntitlementService) {
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
        this.ciemEntitlementService = ciemEntitlementService;
    }

    /** SoD conflict cues: admin+sensitive-data, dual conflicting role tags, NHI with admin+decrypt. */
    public Map<String, Object> sodConflicts(int limit, UUID tenantId) {
        int cap = clamp(limit, 1, 100, 25);
        List<Map<String, Object>> conflicts = new ArrayList<>();
        List<CloudAssetEntity> identities = ciemEntitlementService.listIdentityAssets(tenantId);
        Map<UUID, CloudAssetEntity> byId = index(assets(tenantId));

        for (CloudAssetEntity id : identities) {
            if (conflicts.size() >= cap) break;
            boolean admin = isAdmin(id);
            String blob = blob(id);
            boolean sensitiveWrite = blob.contains("can-decrypt") || blob.contains("kms")
                    || blob.contains("contains-sensitive") || reachesSensitive(id.getId(), byId);
            boolean dualRole = hasDualRoleTags(blob);
            if (!(admin && sensitiveWrite) && !dualRole) continue;

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("principal", label(id));
            row.put("principalId", id.getId().toString());
            row.put("provider", id.getProvider());
            row.put("type", id.getAssetType());
            row.put("adminEquivalent", admin);
            row.put("sensitiveReach", sensitiveWrite);
            row.put("dualRoleTags", dualRole);
            row.put("severity", admin && sensitiveWrite ? "CRITICAL" : "HIGH");
            row.put("category", "SOD_CONFLICT");
            row.put("title", dualRole
                    ? "SoD dual-role tags on " + label(id)
                    : "SoD admin + sensitive data reach: " + label(id));
            row.put("cue", "Segregation-of-duties heuristic — not a formal SoD policy engine");
            conflicts.add(row);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("conflicts", conflicts);
        out.put("count", conflicts.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Wave 9 SoD cues over CIEM inventory — not Falcon Identity / Veza SoD SaaS");
        return out;
    }

    /** Standing admin vs JIT/time-bound privilege hints. */
    public Map<String, Object> standingVsJit(int limit, UUID tenantId) {
        int cap = clamp(limit, 1, 100, 40);
        List<Map<String, Object>> standing = new ArrayList<>();
        List<Map<String, Object>> jitHints = new ArrayList<>();
        for (CloudAssetEntity id : ciemEntitlementService.listIdentityAssets(tenantId)) {
            if (!isAdmin(id)) continue;
            String blob = blob(id);
            boolean jit = TEMP_HINT.matcher(blob).find();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("principal", label(id));
            row.put("principalId", id.getId().toString());
            row.put("provider", id.getProvider());
            row.put("type", id.getAssetType());
            row.put("lastUsed", lastUsed(id));
            row.put("unused", isUnused(id));
            row.put("adminEquivalent", true);
            if (jit) {
                row.put("mode", "JIT_HINT");
                row.put("severity", "MEDIUM");
                row.put("category", "JIT_ADMIN");
                row.put("title", "Time-bound/JIT admin cue: " + label(id));
                if (jitHints.size() < cap) jitHints.add(row);
            } else {
                row.put("mode", "STANDING");
                row.put("severity", isUnused(id) ? "CRITICAL" : "HIGH");
                row.put("category", "STANDING_ADMIN");
                row.put("title", "Standing admin privilege: " + label(id));
                row.put("recommendation", "Convert to JIT / break-glass; remove unused standing admin");
                if (standing.size() < cap) standing.add(row);
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("standing", standing);
        out.put("jitHints", jitHints);
        out.put("standingCount", standing.size());
        out.put("jitCount", jitHints.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Standing vs JIT admin heuristics from tags/metadata — not live PAM/JIT");
        return out;
    }

    /** Access-review export (CSV + row objects) for quarterly reviews. */
    public Map<String, Object> accessReviewExport(UUID tenantId) {
        StringBuilder csv = new StringBuilder();
        csv.append("principal,provider,type,admin,unused,lastUsed,owners,mode\n");
        List<Map<String, Object>> rows = new ArrayList<>();
        for (CloudAssetEntity id : ciemEntitlementService.listIdentityAssets(tenantId)) {
            boolean admin = isAdmin(id);
            boolean unused = isUnused(id);
            String mode = admin
                    ? (TEMP_HINT.matcher(blob(id)).find() ? "JIT_HINT" : "STANDING_ADMIN")
                    : "STANDARD";
            List<String> owners = AttackPathRankerService.ownersFromTags(id.getTagsJson());
            String last = lastUsed(id);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("principal", label(id));
            row.put("principalId", id.getId().toString());
            row.put("provider", nullToEmpty(id.getProvider()));
            row.put("type", nullToEmpty(id.getAssetType()));
            row.put("admin", admin);
            row.put("unused", unused);
            row.put("lastUsed", last);
            row.put("owners", owners);
            row.put("mode", mode);
            rows.add(row);
            csv.append(csvEsc(label(id))).append(',')
                    .append(csvEsc(nullToEmpty(id.getProvider()))).append(',')
                    .append(csvEsc(nullToEmpty(id.getAssetType()))).append(',')
                    .append(admin).append(',')
                    .append(unused).append(',')
                    .append(csvEsc(last == null ? "" : last)).append(',')
                    .append(csvEsc(String.join(";", owners))).append(',')
                    .append(mode).append('\n');
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("filename", "vulnscan-access-review.csv");
        out.put("contentType", "text/csv");
        out.put("csv", csv.toString());
        out.put("rows", rows);
        out.put("count", rows.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "CSV access-review export for quarterly campaigns — not continuous IdP review SaaS");
        return out;
    }

    /** Trust-path visualization: assumes/admin-of chains with hopDetails for UI. */
    public Map<String, Object> trustPathViz(int limit, UUID tenantId) {
        int cap = clamp(limit, 1, 50, 20);
        List<CloudAssetEntity> assets = assets(tenantId);
        Map<UUID, CloudAssetEntity> byId = index(assets);
        Set<UUID> ids = byId.keySet();
        Map<UUID, List<CloudAssetEdgeEntity>> adj = new LinkedHashMap<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            if (!ids.contains(e.getFromAssetId()) || !ids.contains(e.getToAssetId())) continue;
            String rel = e.getRelation() == null ? "" : e.getRelation().toLowerCase(Locale.ROOT);
            if (!(rel.contains("assumes") || rel.contains("admin-of") || rel.contains("trusts")
                    || rel.contains("federat"))) continue;
            adj.computeIfAbsent(e.getFromAssetId(), k -> new ArrayList<>()).add(e);
        }
        List<Map<String, Object>> paths = new ArrayList<>();
        for (CloudAssetEntity start : ciemEntitlementService.listIdentityAssets(tenantId)) {
            if (paths.size() >= cap) break;
            List<CloudAssetEdgeEntity> outs = adj.getOrDefault(start.getId(), List.of());
            for (CloudAssetEdgeEntity e : outs) {
                if (paths.size() >= cap) break;
                CloudAssetEntity to = byId.get(e.getToAssetId());
                if (to == null) continue;
                List<Map<String, Object>> hopDetails = new ArrayList<>();
                hopDetails.add(Map.of("kind", "asset", "label", label(start), "assetId", start.getId().toString()));
                hopDetails.add(Map.of("kind", "edge", "relation", e.getRelation()));
                hopDetails.add(Map.of("kind", "asset", "label", label(to), "assetId", to.getId().toString()));
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("from", label(start));
                row.put("to", label(to));
                row.put("relation", e.getRelation());
                row.put("path", List.of(label(start), e.getRelation(), label(to)));
                row.put("hopDetails", hopDetails);
                row.put("crossAccount", !sameAccount(start, to));
                row.put("severity", !sameAccount(start, to) ? "HIGH" : "MEDIUM");
                row.put("category", "TRUST_PATH");
                paths.add(row);
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("paths", paths);
        out.put("count", paths.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Trust-path viz over assumes/admin-of/trust edges");
        return out;
    }

    /** Issue-queue cues for SecurityGraphService. */
    public List<Map<String, Object>> issueCues(int limit, UUID tenantId) {
        int cap = clamp(limit, 1, 40, 15);
        List<Map<String, Object>> issues = new ArrayList<>();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> sod = (List<Map<String, Object>>) sodConflicts(cap, tenantId)
                .getOrDefault("conflicts", List.of());
        issues.addAll(sod);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> standing = (List<Map<String, Object>>) standingVsJit(cap, tenantId)
                .getOrDefault("standing", List.of());
        for (Map<String, Object> s : standing) {
            if (issues.size() >= cap * 2) break;
            issues.add(s);
        }
        return issues;
    }

    private boolean reachesSensitive(UUID fromId, Map<UUID, CloudAssetEntity> byId) {
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            if (!fromId.equals(e.getFromAssetId())) continue;
            CloudAssetEntity to = byId.get(e.getToAssetId());
            if (to == null) continue;
            String type = to.getAssetType() == null ? "" : to.getAssetType().toLowerCase(Locale.ROOT);
            String rel = e.getRelation() == null ? "" : e.getRelation().toLowerCase(Locale.ROOT);
            if (rel.contains("can-decrypt") || rel.contains("can-read-secret")
                    || type.contains("secret") || type.contains("kms") || type.contains("s3")
                    || type.contains("rds") || type.contains("bucket")) {
                return true;
            }
        }
        return false;
    }

    private boolean isAdmin(CloudAssetEntity identity) {
        Map<String, Object> detail = ciemEntitlementService.entitlementsFor(identity);
        return Boolean.TRUE.equals(detail.get("adminEquivalent"));
    }

    private static boolean hasDualRoleTags(String blob) {
        boolean finance = blob.contains("finance") || blob.contains("payroll") || blob.contains("treasury");
        boolean engAdmin = blob.contains("platform-admin") || blob.contains("cluster-admin")
                || blob.contains("security-admin");
        boolean deploy = blob.contains("deployer") || blob.contains("release");
        boolean audit = blob.contains("auditor") || blob.contains("compliance");
        return (finance && engAdmin) || (deploy && audit);
    }

    private static boolean isUnused(CloudAssetEntity identity) {
        String meta = identity.getMetadataJson() == null ? "" : identity.getMetadataJson().toLowerCase(Locale.ROOT);
        return meta.contains("unused") || meta.contains("accessadvisor") || meta.contains("\"lastused\":null");
    }

    private static String lastUsed(CloudAssetEntity identity) {
        String meta = identity.getMetadataJson();
        if (meta == null) return null;
        Matcher m = LAST_USED.matcher(meta);
        return m.find() ? m.group(1) : null;
    }

    private static boolean sameAccount(CloudAssetEntity a, CloudAssetEntity b) {
        String aa = a.getAccountId() == null ? "" : a.getAccountId();
        String bb = b.getAccountId() == null ? "" : b.getAccountId();
        return !aa.isBlank() && aa.equals(bb);
    }

    private List<CloudAssetEntity> assets(UUID tenantId) {
        return tenantId == null
                ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }

    private static Map<UUID, CloudAssetEntity> index(List<CloudAssetEntity> assets) {
        Map<UUID, CloudAssetEntity> m = new LinkedHashMap<>();
        for (CloudAssetEntity a : assets) m.put(a.getId(), a);
        return m;
    }

    private static String blob(CloudAssetEntity a) {
        return ((a.getTagsJson() == null ? "" : a.getTagsJson()) + " "
                + (a.getMetadataJson() == null ? "" : a.getMetadataJson()) + " "
                + (a.getName() == null ? "" : a.getName()) + " "
                + (a.getAssetType() == null ? "" : a.getAssetType())).toLowerCase(Locale.ROOT);
    }

    private static String label(CloudAssetEntity a) {
        if (a.getName() != null && !a.getName().isBlank()) return a.getName();
        if (a.getExternalId() != null && !a.getExternalId().isBlank()) return a.getExternalId();
        return a.getId().toString();
    }

    private static String tid(UUID tenantId) {
        return tenantId == null ? null : tenantId.toString();
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    private static String csvEsc(String s) {
        if (s == null) return "";
        if (s.contains(",") || s.contains("\"") || s.contains("\n")) {
            return "\"" + s.replace("\"", "\"\"") + "\"";
        }
        return s;
    }

    private static int clamp(int v, int min, int max, int dflt) {
        if (v <= 0) return dflt;
        return Math.max(min, Math.min(max, v));
    }
}
