package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrAgentEntity;
import com.vulnscan.core.entity.EdrPolicyEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.EdrPolicyRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Asset hygiene pack (Wiz/Falcon inventory ops): stale assets, shadow IT, sensor health,
 * prevention-policy coverage, multi-cloud posture comparison.
 */
@Service
public class HygienePostureService {

    private final CloudAssetRepository assetRepository;
    private final EdrAgentRepository agentRepository;
    private final EdrPolicyRepository policyRepository;

    public HygienePostureService(CloudAssetRepository assetRepository,
                                 EdrAgentRepository agentRepository,
                                 EdrPolicyRepository policyRepository) {
        this.assetRepository = assetRepository;
        this.agentRepository = agentRepository;
        this.policyRepository = policyRepository;
    }

    /** 1) Stale / zombie inventory assets (not seen in N days). */
    public Map<String, Object> staleAssets(int days, int limit, UUID tenantId) {
        int cap = cap(limit);
        int staleDays = Math.max(1, Math.min(days, 365));
        Instant cutoff = Instant.now().minus(Duration.ofDays(staleDays));
        List<Map<String, Object>> rows = new ArrayList<>();
        int stale = 0;
        for (CloudAssetEntity a : assets(tenantId)) {
            Instant seen = a.getLastSeenAt() == null ? Instant.EPOCH : a.getLastSeenAt();
            if (seen.isAfter(cutoff)) continue;
            stale++;
            if (rows.size() >= cap) continue;
            long ageDays = Duration.between(seen, Instant.now()).toDays();
            Map<String, Object> row = baseAsset(a);
            row.put("lastSeenAt", seen.toString());
            row.put("ageDays", ageDays);
            row.put("severity", ageDays > 90 ? "HIGH" : "MEDIUM");
            rows.add(row);
        }
        return out("staleAssets", stale, rows, tenantId,
                "Assets with lastSeen older than " + staleDays + "d (inventory hygiene)");
    }

    /** 2) Shadow IT — untagged / no-owner / unknown account assets. */
    public Map<String, Object> shadowIt(int limit, UUID tenantId) {
        int cap = cap(limit);
        List<Map<String, Object>> rows = new ArrayList<>();
        int untagged = 0;
        int noOwner = 0;
        int unknownAccount = 0;
        for (CloudAssetEntity a : assets(tenantId)) {
            String tags = a.getTagsJson() == null ? "" : a.getTagsJson();
            List<String> owners = AttackPathRankerService.ownersFromTags(tags);
            boolean emptyTags = tags.isBlank() || "{}".equals(tags.trim());
            boolean noOwn = owners.isEmpty();
            boolean unkAcct = a.getAccountId() == null || a.getAccountId().isBlank()
                    || "unknown".equalsIgnoreCase(a.getAccountId());
            if (!(emptyTags || noOwn || unkAcct)) continue;
            if (emptyTags) untagged++;
            if (noOwn) noOwner++;
            if (unkAcct) unknownAccount++;
            if (rows.size() >= cap) continue;
            Map<String, Object> row = baseAsset(a);
            row.put("untagged", emptyTags);
            row.put("noOwner", noOwn);
            row.put("unknownAccount", unkAcct);
            row.put("severity", (emptyTags && noOwn) ? "HIGH" : "MEDIUM");
            rows.add(row);
        }
        Map<String, Object> out = out("shadowAssets", untagged + noOwner, rows, tenantId,
                "Shadow-IT cues: missing tags/owners/accountId");
        out.put("untagged", untagged);
        out.put("noOwner", noOwner);
        out.put("unknownAccount", unknownAccount);
        return out;
    }

    /** 3) EDR sensor health dashboard (Falcon sensor health style). */
    public Map<String, Object> sensorHealth(int limit, UUID tenantId) {
        int cap = cap(limit);
        List<EdrAgentEntity> agents = agentRepository.findAll();
        Instant staleCut = Instant.now().minus(Duration.ofDays(7));
        int online = 0;
        int offline = 0;
        int rfm = 0;
        int contained = 0;
        int stale = 0;
        List<Map<String, Object>> rows = new ArrayList<>();
        Map<String, Integer> byStatus = new LinkedHashMap<>();
        for (EdrAgentEntity a : agents) {
            String status = a.getStatus() == null ? "unknown" : a.getStatus().toLowerCase(Locale.ROOT);
            byStatus.merge(status, 1, Integer::sum);
            boolean isOnline = status.contains("online") || status.contains("normal") || status.equals("active");
            if (isOnline) online++;
            else offline++;
            if (a.isReducedFunctionality()) rfm++;
            if (a.isContained()) contained++;
            Instant seen = a.getLastSeenAt() == null ? Instant.EPOCH : a.getLastSeenAt();
            if (seen.isBefore(staleCut)) stale++;
            if (rows.size() >= cap) continue;
            if (isOnline && !a.isReducedFunctionality() && seen.isAfter(staleCut)) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("agentId", a.getId().toString());
            row.put("hostname", a.getHostname());
            row.put("provider", a.getProvider());
            row.put("status", a.getStatus());
            row.put("agentVersion", a.getAgentVersion());
            row.put("reducedFunctionality", a.isReducedFunctionality());
            row.put("contained", a.isContained());
            row.put("lastSeenAt", seen.toString());
            row.put("severity", a.isReducedFunctionality() || !isOnline ? "HIGH" : "MEDIUM");
            rows.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("agents", agents.size());
        out.put("online", online);
        out.put("offline", offline);
        out.put("reducedFunctionality", rfm);
        out.put("contained", contained);
        out.put("stale7d", stale);
        out.put("byStatus", byStatus);
        out.put("issues", rows);
        out.put("count", rows.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Falcon-style sensor health over synced EDR agents");
        return out;
    }

    /** 4) Prevention / response policy coverage gaps. */
    public Map<String, Object> policyCoverage(int limit, UUID tenantId) {
        int cap = cap(limit);
        List<EdrPolicyEntity> policies = policyRepository.findAllByOrderByNameAsc();
        List<EdrAgentEntity> agents = agentRepository.findAll();
        int prevention = 0;
        int response = 0;
        int disabled = 0;
        List<Map<String, Object>> weak = new ArrayList<>();
        for (EdrPolicyEntity p : policies) {
            String kind = p.getPolicyType() == null ? "" : p.getPolicyType().toLowerCase(Locale.ROOT);
            String name = p.getName() == null ? "" : p.getName().toLowerCase(Locale.ROOT);
            boolean prev = kind.contains("prevention") || name.contains("prevention");
            boolean resp = kind.contains("response") || name.contains("response");
            if (prev) prevention++;
            if (resp) response++;
            boolean off = !p.isEnabled();
            if (off) disabled++;
            boolean unassigned = p.getAssignedHosts() <= 0 && agents.size() > 0;
            if ((off || unassigned) && weak.size() < cap) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("policyId", p.getId().toString());
                row.put("name", p.getName());
                row.put("type", p.getPolicyType());
                row.put("enabled", p.isEnabled());
                row.put("assignedHosts", p.getAssignedHosts());
                row.put("provider", p.getProvider());
                row.put("severity", off ? "HIGH" : "MEDIUM");
                row.put("issue", off ? "Policy disabled" : "Policy has zero assigned hosts");
                weak.add(row);
            }
        }
        double coverage = agents.isEmpty() ? 0.0
                : Math.min(100.0, (prevention > 0 ? 50.0 : 0.0) + (response > 0 ? 30.0 : 0.0)
                + (disabled == 0 && !policies.isEmpty() ? 20.0 : 0.0));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("policies", policies.size());
        out.put("preventionPolicies", prevention);
        out.put("responsePolicies", response);
        out.put("disabledPolicies", disabled);
        out.put("agents", agents.size());
        out.put("coverageScore", coverage);
        out.put("gaps", weak);
        out.put("count", weak.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "EDR prevention/response policy coverage cue (not Falcon policy engine)");
        return out;
    }

    /** 5) Multi-cloud posture comparison (AWS vs Azure vs GCP). */
    public Map<String, Object> multiCloudComparison(UUID tenantId) {
        Map<String, int[]> stats = new LinkedHashMap<>();
        for (String p : List.of("aws", "azure", "gcp", "other")) {
            stats.put(p, new int[]{0, 0, 0, 0}); // total, public, highCrit, compute
        }
        for (CloudAssetEntity a : assets(tenantId)) {
            String p = normalizeProvider(a.getProvider());
            int[] s = stats.get(p);
            s[0]++;
            if (a.isPublicExposure()) s[1]++;
            if (a.getCriticality() >= 4) s[2]++;
            if (isCompute(a.getAssetType())) s[3]++;
        }
        List<Map<String, Object>> clouds = new ArrayList<>();
        for (Map.Entry<String, int[]> e : stats.entrySet()) {
            if (e.getValue()[0] == 0 && !"other".equals(e.getKey())) continue;
            if (e.getValue()[0] == 0) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("provider", e.getKey());
            row.put("assets", e.getValue()[0]);
            row.put("public", e.getValue()[1]);
            row.put("highCriticality", e.getValue()[2]);
            row.put("compute", e.getValue()[3]);
            double risk = e.getValue()[0] == 0 ? 0
                    : (100.0 * e.getValue()[1] / e.getValue()[0]) + e.getValue()[2] * 2.0;
            row.put("riskIndex", Math.min(100, Math.round(risk)));
            clouds.add(row);
        }
        clouds.sort((a, b) -> Integer.compare(
                ((Number) b.get("riskIndex")).intValue(),
                ((Number) a.get("riskIndex")).intValue()));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("clouds", clouds);
        out.put("count", clouds.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Multi-cloud inventory risk comparison");
        return out;
    }

    private List<CloudAssetEntity> assets(UUID tenantId) {
        return tenantId == null ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }

    private static Map<String, Object> baseAsset(CloudAssetEntity a) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("assetId", a.getId().toString());
        row.put("name", a.getName());
        row.put("type", a.getAssetType());
        row.put("provider", a.getProvider());
        row.put("accountId", a.getAccountId());
        row.put("public", a.isPublicExposure());
        row.put("criticality", a.getCriticality());
        return row;
    }

    private static Map<String, Object> out(String key, int total, List<Map<String, Object>> rows,
                                           UUID tenantId, String cue) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(key, total);
        out.put("items", rows);
        out.put("count", rows.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", cue);
        return out;
    }

    private static String tid(UUID tenantId) {
        return tenantId == null ? null : tenantId.toString();
    }

    private static int cap(int limit) {
        return Math.max(1, Math.min(limit, 100));
    }

    private static String normalizeProvider(String p) {
        if (p == null) return "other";
        String x = p.toLowerCase(Locale.ROOT);
        if (x.contains("aws") || x.equals("amazon")) return "aws";
        if (x.contains("azure") || x.contains("microsoft")) return "azure";
        if (x.contains("gcp") || x.contains("google")) return "gcp";
        return "other";
    }

    private static boolean isCompute(String type) {
        if (type == null) return false;
        String t = type.toLowerCase(Locale.ROOT);
        return t.contains("ec2") || t.contains("instance") || t.contains("vm")
                || t.contains("gce") || t.contains("compute") || t.contains("node");
    }
}
