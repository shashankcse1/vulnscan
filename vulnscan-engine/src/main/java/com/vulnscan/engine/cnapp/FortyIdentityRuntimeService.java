package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrAlertEntity;
import com.vulnscan.core.entity.EdrSyncedAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAlertRepository;
import com.vulnscan.core.repository.EdrSyncedAssetRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Wave 19 Forty Pack — identity/runtime cues (11–20).
 */
@Service
public class FortyIdentityRuntimeService {

    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;
    private final EdrAlertRepository alertRepository;
    private final EdrSyncedAssetRepository syncedAssetRepository;
    private final CloudEdrCoverageService cloudEdrCoverageService;

    public FortyIdentityRuntimeService(CloudAssetRepository assetRepository,
                                       CloudAssetEdgeRepository edgeRepository,
                                       EdrAlertRepository alertRepository,
                                       EdrSyncedAssetRepository syncedAssetRepository,
                                       CloudEdrCoverageService cloudEdrCoverageService) {
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
        this.alertRepository = alertRepository;
        this.syncedAssetRepository = syncedAssetRepository;
        this.cloudEdrCoverageService = cloudEdrCoverageService;
    }

    /** 11) Root / break-glass unused long-lived keys. */
    public Map<String, Object> breakGlassKeys(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "iam", "user", "access-key", "root", "break-glass", "key")) continue;
            String b = FortyPackSupport.blob(a);
            boolean breakGlass = b.contains("root") || b.contains("break-glass") || b.contains("breakglass")
                    || b.contains("emergency") || (a.getName() != null && a.getName().toLowerCase(Locale.ROOT).contains("root"));
            boolean unused = b.contains("unused") || b.contains("lastused\":null") || b.contains("\"lastused\": null")
                    || FortyPackSupport.metaHas(a, "never-used", "daysunused");
            boolean longLived = b.contains("accesskey") || b.contains("access-key") || b.contains("long-lived")
                    || FortyPackSupport.typeHas(a, "access-key", "key");
            if (!(breakGlass || (longLived && unused))) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseAsset(a);
            row.put("severity", "CRITICAL");
            row.put("reason", breakGlass ? "root/break-glass identity cue" : "unused long-lived key");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Root/break-glass and unused long-lived key cues — not live IdP product");
    }

    /** 12) MFA-absent admin identities. */
    public Map<String, Object> mfaAbsentAdmins(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "iam", "user", "role", "principal", "identity")) continue;
            boolean admin = FortyPackSupport.metaHas(a, "administrator", "adminaccess", "admin-of")
                    || (a.getName() != null && a.getName().toLowerCase(Locale.ROOT).contains("admin"));
            if (!admin) continue;
            boolean mfa = FortyPackSupport.metaHas(a, "mfaenabled\":true", "mfa\":true", "mfaactive");
            boolean noMfa = FortyPackSupport.metaHas(a, "mfaenabled\":false", "mfa\":false", "nomfa", "mfa_missing")
                    || !mfa;
            if (!noMfa) continue;
            if (mfa) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseAsset(a);
            row.put("severity", "HIGH");
            row.put("reason", "admin-equivalent without MFA evidence");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Admin identities lacking MFA metadata — CIEM inventory cue");
    }

    /** 13) External IdP trust without conditions. */
    public Map<String, Object> externalIdpTrusts(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            String rel = e.getRelation() == null ? "" : e.getRelation().toLowerCase(Locale.ROOT);
            if (!(rel.contains("trust") || rel.contains("federat") || rel.contains("saml")
                    || rel.contains("oidc") || rel.contains("external-id"))) continue;
            // condition-less cue when relation or we check assets
            CloudAssetEntity from = assetRepository.findById(e.getFromAssetId()).orElse(null);
            if (from != null && tenantId != null && from.getTenantId() != null
                    && !FortyPackSupport.scope(tenantId).equals(from.getTenantId())) continue;
            boolean conditioned = rel.contains("condition") || (from != null
                    && FortyPackSupport.metaHas(from, "condition", "externalid", "audiencerestriction"));
            if (conditioned) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = from == null ? new LinkedHashMap<>() : FortyPackSupport.baseAsset(from);
            row.put("relation", e.getRelation());
            row.put("severity", "HIGH");
            row.put("reason", "external trust without condition cue");
            items.add(row);
        }
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.metaHas(a, "federated", "saml", "oidc", "externalidp", "sts:assume")) continue;
            if (FortyPackSupport.metaHas(a, "condition", "externalid")) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = FortyPackSupport.baseAsset(a);
            row.put("severity", "HIGH");
            row.put("reason", "federation metadata without condition");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "External IdP/federation trusts without condition cues — graph heuristic");
    }

    /** 14) Service account key age / rotation overdue. */
    public Map<String, Object> saKeyRotationOverdue(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        Instant cut = Instant.now().minus(Duration.ofDays(90));
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "service-account", "serviceaccount", "sa-", "access-key",
                    "app-registration", "client-secret", "nhi")) continue;
            Instant seen = a.getLastSeenAt() == null ? Instant.EPOCH : a.getLastSeenAt();
            boolean oldMeta = FortyPackSupport.metaHas(a, "ageDays", "created", "rotationoverdue", "keyage");
            boolean overdue = seen.isBefore(cut) || FortyPackSupport.metaHas(a, "rotationoverdue", "expired",
                    "age>90", "daysold");
            if (!overdue && !oldMeta) continue;
            if (seen.isAfter(cut) && !FortyPackSupport.metaHas(a, "rotationoverdue", "expired")) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseAsset(a);
            row.put("severity", "HIGH");
            row.put("reason", "NHI/SA key rotation overdue cue");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Service-account / NHI key age cues — rotate long-lived credentials");
    }

    /** 15) Privileged pod / hostPath escape cues. */
    public Map<String, Object> privilegedPodEscape(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "pod", "workload", "deployment", "daemonset", "container",
                    "k8s", "eks", "aks", "gke")) continue;
            if (!FortyPackSupport.metaHas(a, "privileged", "hostpath", "hostnetwork", "hostpid",
                    "allowprivilegeescalation\":true", "capabilities\":[\"all\"")) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseAsset(a);
            row.put("severity", "CRITICAL");
            row.put("reason", "privileged/hostPath workload metadata");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Privileged/hostPath K8s workload cues from inventory metadata");
    }

    /** 16) Privileged container runtime Falco joins. */
    public Map<String, Object> falcoPrivilegedJoins(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EdrSyncedAssetEntity a : syncedAssetRepository.findByKindOrderByNameAsc("falco")) {
            String blob = ((a.getName() == null ? "" : a.getName()) + " "
                    + (a.getExternalId() == null ? "" : a.getExternalId()) + " "
                    + (a.getStatus() == null ? "" : a.getStatus())).toLowerCase(Locale.ROOT);
            if (!(blob.contains("privileg") || blob.contains("container") || blob.contains("escape")
                    || blob.contains("sys_admin") || blob.contains("hostpath"))) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", a.getId() == null ? null : a.getId().toString());
            row.put("name", a.getName());
            row.put("status", a.getStatus());
            row.put("kind", "falco");
            row.put("severity", "HIGH");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Falco privileged-container event joins — OSS runtime cue, not Falcon");
    }

    /** 17) Lateral RDP/SSH between public hosts. */
    public Map<String, Object> lateralAdminPorts(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        Map<UUID, CloudAssetEntity> byId = assets(tenantId).stream()
                .collect(Collectors.toMap(CloudAssetEntity::getId, a -> a, (x, y) -> x));
        Set<UUID> publicIds = byId.values().stream().filter(CloudAssetEntity::isPublicExposure)
                .map(CloudAssetEntity::getId).collect(Collectors.toSet());
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            String rel = e.getRelation() == null ? "" : e.getRelation().toLowerCase(Locale.ROOT);
            if (!(rel.contains("/22") || rel.contains("/3389") || rel.contains("ssh") || rel.contains("rdp"))) {
                continue;
            }
            if (!(publicIds.contains(e.getFromAssetId()) || publicIds.contains(e.getToAssetId()))) continue;
            if (items.size() >= cap) continue;
            CloudAssetEntity a = byId.getOrDefault(e.getToAssetId(), byId.get(e.getFromAssetId()));
            Map<String, Object> row = a == null ? new LinkedHashMap<>() : FortyPackSupport.baseAsset(a);
            row.put("relation", e.getRelation());
            row.put("severity", "CRITICAL");
            row.put("reason", "admin port on/near public asset");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Public hosts with SSH/RDP opens — lateral movement surface cue");
    }

    /** 18) Suspicious cron / persistence osquery cues. */
    public Map<String, Object> osqueryPersistence(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EdrSyncedAssetEntity a : syncedAssetRepository.findByKindOrderByNameAsc("osquery")) {
            String blob = ((a.getName() == null ? "" : a.getName()) + " "
                    + (a.getExternalId() == null ? "" : a.getExternalId())).toLowerCase(Locale.ROOT);
            if (!(blob.contains("cron") || blob.contains("launchd") || blob.contains("systemd")
                    || blob.contains("persist") || blob.contains("autorun") || blob.contains("startup"))) {
                continue;
            }
            if (items.size() >= cap) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", a.getId() == null ? null : a.getId().toString());
            row.put("name", a.getName());
            row.put("kind", "osquery");
            row.put("severity", "MEDIUM");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Osquery persistence/cron cues — host posture lite");
    }

    /** 19) EDR isolation candidates (critical + public + uncovered). */
    public Map<String, Object> edrIsolationCandidates(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        Map<String, Object> uncovered = cloudEdrCoverageService.uncoveredPublicCompute(cap, tenantId);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> rows = uncovered.get("uncovered") instanceof List<?> l
                ? (List<Map<String, Object>>) l : List.of();
        List<Map<String, Object>> items = new ArrayList<>();
        for (Map<String, Object> r : rows) {
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>(r);
            row.putIfAbsent("severity", "CRITICAL");
            row.putIfAbsent("reason", "public compute without EDR coverage — isolation candidate");
            items.add(row);
        }
        if (items.isEmpty()) {
            for (CloudAssetEntity a : assets(tenantId)) {
                if (!a.isPublicExposure() || a.getCriticality() < 4) continue;
                if (items.size() >= cap) break;
                Map<String, Object> row = FortyPackSupport.baseAsset(a);
                row.put("severity", "HIGH");
                row.put("reason", "critical public compute — review EDR coverage");
                items.add(row);
            }
        }
        return FortyPackSupport.out(items, tenantId,
                "Isolation candidates: public/critical compute lacking EDR — control-plane cue");
    }

    /** 20) Beaconing / rare process heuristics from EDR alerts. */
    public Map<String, Object> beaconingAlerts(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EdrAlertEntity a : alertRepository.findAll()) {
            String blob = ((a.getTitle() == null ? "" : a.getTitle()) + " "
                    + (a.getSeverity() == null ? "" : a.getSeverity()) + " "
                    + (a.getStatus() == null ? "" : a.getStatus())).toLowerCase(Locale.ROOT);
            // EdrAlertEntity fields may vary — use toString fallback
            blob = blob + " " + String.valueOf(a).toLowerCase(Locale.ROOT);
            if (!(blob.contains("beacon") || blob.contains("c2") || blob.contains("rare")
                    || blob.contains("anomal") || blob.contains("powershell") || blob.contains("mimikatz")
                    || blob.contains("cobalt") || blob.contains("lateral"))) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("alertId", a.getId() == null ? null : a.getId().toString());
            row.put("title", a.getTitle());
            row.put("severity", a.getSeverity() == null ? "HIGH" : a.getSeverity());
            row.put("status", a.getStatus());
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "EDR alert beaconing/rare-process heuristics — synced alerts only");
    }

    private List<CloudAssetEntity> assets(UUID tenantId) {
        return tenantId == null ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }
}
