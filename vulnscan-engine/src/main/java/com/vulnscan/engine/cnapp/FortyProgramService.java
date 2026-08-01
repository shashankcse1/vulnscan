package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.AuditEventEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RemediationCampaignEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.webhook.WebhookService;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

/**
 * Wave 19 Forty Pack — program / governance cues (31–40).
 */
@Service
public class FortyProgramService {

    private final FindingRepository findingRepository;
    private final CloudAssetRepository assetRepository;
    private final RemediationCampaignRepository campaignRepository;
    private final AuditService auditService;
    private final WebhookService webhookService;
    private final CompliancePackService compliancePackService;
    private final PostureScoreService postureScoreService;

    public FortyProgramService(FindingRepository findingRepository,
                               CloudAssetRepository assetRepository,
                               RemediationCampaignRepository campaignRepository,
                               AuditService auditService,
                               WebhookService webhookService,
                               CompliancePackService compliancePackService,
                               PostureScoreService postureScoreService) {
        this.findingRepository = findingRepository;
        this.assetRepository = assetRepository;
        this.campaignRepository = campaignRepository;
        this.auditService = auditService;
        this.webhookService = webhookService;
        this.compliancePackService = compliancePackService;
        this.postureScoreService = postureScoreService;
    }

    /** 31) Findings past SLA with no assignee. */
    public Map<String, Object> slaBreachedUnassigned(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        Instant now = Instant.now();
        List<Map<String, Object>> items = new ArrayList<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            boolean breached = f.isSlaBreached()
                    || (f.getSlaDueAt() != null && f.getSlaDueAt().isBefore(now));
            if (!breached) continue;
            if (f.getAssignee() != null && !f.getAssignee().isBlank()) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseFinding(f);
            row.put("slaDueAt", f.getSlaDueAt() == null ? null : f.getSlaDueAt().toString());
            row.put("severity", "HIGH");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "SLA-breached open findings without assignee — triage owners first");
    }

    /** 32) Campaigns stuck OPEN > N days. */
    public Map<String, Object> stuckCampaigns(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        Instant cut = Instant.now().minus(Duration.ofDays(14));
        List<Map<String, Object>> items = new ArrayList<>();
        for (RemediationCampaignEntity c : campaignRepository.findAll()) {
            if (tenantId != null && c.getTenantId() != null
                    && !FortyPackSupport.scope(tenantId).equals(c.getTenantId())) continue;
            String st = c.getStatus() == null ? "" : c.getStatus().toUpperCase(Locale.ROOT);
            if ("FIXED".equals(st) || "CLOSED".equals(st)) continue;
            Instant updated = c.getUpdatedAt() == null ? c.getCreatedAt() : c.getUpdatedAt();
            if (updated == null || updated.isAfter(cut)) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("campaignId", c.getId().toString());
            row.put("campaignKey", c.getCampaignKey());
            row.put("title", c.getTitle());
            row.put("status", c.getStatus());
            row.put("assignee", c.getAssignee());
            row.put("updatedAt", updated.toString());
            row.put("ageDays", Duration.between(updated, Instant.now()).toDays());
            row.put("severity", "MEDIUM");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Remediation campaigns OPEN/IN_PROGRESS older than 14d — nudge owners");
    }

    /** 33) Duplicate finding clusters across scanners. */
    public Map<String, Object> duplicateClusters(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        Map<String, List<FindingEntity>> byKey = new LinkedHashMap<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            String key = (f.getCveId() != null && !f.getCveId().isBlank()
                    ? f.getCveId()
                    : (f.getTitle() == null ? "x" : f.getTitle())).toLowerCase(Locale.ROOT);
            byKey.computeIfAbsent(key, k -> new ArrayList<>()).add(f);
        }
        List<Map<String, Object>> items = new ArrayList<>();
        for (Map.Entry<String, List<FindingEntity>> e : byKey.entrySet()) {
            if (e.getValue().size() < 2) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("clusterKey", e.getKey());
            row.put("count", e.getValue().size());
            row.put("scanners", e.getValue().stream()
                    .map(f -> f.getCategory() == null ? "?" : f.getCategory().name())
                    .distinct().toList());
            row.put("severity", e.getValue().size() >= 3 ? "HIGH" : "MEDIUM");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Duplicate CVE/title clusters across scanners — consolidate triage");
    }

    /** 34) Accepted-risk review due. */
    public Map<String, Object> acceptedRiskReviewDue(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        Instant cut = Instant.now().minus(Duration.ofDays(90));
        List<Map<String, Object>> items = new ArrayList<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() != FindingStatus.ACCEPTED) continue;
            Instant seen = f.getFirstSeen() == null ? Instant.EPOCH : f.getFirstSeen();
            if (seen.isAfter(cut)) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseFinding(f);
            row.put("acceptedAgeDays", Duration.between(seen, Instant.now()).toDays());
            row.put("severity", "MEDIUM");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "ACCEPTED findings older than 90d — schedule risk re-review");
    }

    /** 35) Compliance control fails without linked issue. */
    public Map<String, Object> complianceFailsUnlinked(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        Map<String, Object> summary = compliancePackService.summary();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> packs = summary.get("frameworks") instanceof List<?> l
                ? (List<Map<String, Object>>) l : List.of();
        List<Map<String, Object>> items = new ArrayList<>();
        for (Map<String, Object> p : packs) {
            Object failed = p.get("failed");
            int n = failed instanceof Number num ? num.intValue() : 0;
            if (n <= 0) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("packId", p.get("packId"));
            row.put("name", p.get("name"));
            row.put("failed", n);
            row.put("passed", p.get("passed"));
            row.put("severity", "HIGH");
            row.put("reason", "failed controls — link Issues/campaigns");
            items.add(row);
        }
        if (items.isEmpty() && summary.get("failedControls") instanceof Number n && n.intValue() > 0) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("failedControls", n);
            row.put("severity", "HIGH");
            items.add(row);
        }
        Map<String, Object> out = FortyPackSupport.out(items, tenantId,
                "Compliance pack fails needing linked remediation issues");
        out.put("failedControls", summary.get("failedControls"));
        return out;
    }

    /** 36) Tenant coverage gaps. */
    public Map<String, Object> tenantCoverageGaps(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (a.getTenantId() != null && !TenantScope.UNSCOPED.equals(a.getTenantId())) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseAsset(a);
            row.put("severity", "LOW");
            row.put("reason", "asset on UNSCOPED tenant — stamp X-Tenant-Id on ingest");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Assets still on UNSCOPED tenant stamp — soft-tenant hygiene");
    }

    /** 37) Audit anomalies (high-priv action burst). */
    public Map<String, Object> auditAnomalies(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        Instant since = Instant.now().minus(Duration.ofHours(24));
        Map<String, Integer> byAction = new TreeMap<>();
        List<Map<String, Object>> hot = new ArrayList<>();
        for (AuditEventEntity e : auditService.exportSince(since, 500, tenantId)) {
            String action = e.getAction() == null ? "UNKNOWN" : e.getAction();
            byAction.merge(action, 1, Integer::sum);
            String a = action.toUpperCase(Locale.ROOT);
            boolean priv = a.contains("TICKET") || a.contains("CONTAIN") || a.contains("DELETE")
                    || a.contains("FIX_PR") || a.contains("ACCEPT") || a.contains("ADMIN")
                    || a.contains("ISOLAT") || a.contains("RTR");
            if (!priv) continue;
            if (hot.size() >= cap) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("action", e.getAction());
            row.put("actor", e.getActor());
            row.put("resourceType", e.getResourceType());
            row.put("resourceId", e.getResourceId());
            row.put("at", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
            row.put("severity", "MEDIUM");
            hot.add(row);
        }
        Map<String, Object> out = FortyPackSupport.out(hot, tenantId,
                "High-priv audit events in last 24h — anomaly review cue");
        out.put("actionCounts", byAction);
        return out;
    }

    /** 38) Webhook delivery / config gaps. */
    public Map<String, Object> webhookGaps(int limit, UUID tenantId) {
        Map<String, Object> st = webhookService.status();
        Map<String, Object> cfg = webhookService.config();
        List<Map<String, Object>> items = new ArrayList<>();
        if (!Boolean.TRUE.equals(st.get("configured"))) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("issue", "WEBHOOK_UNCONFIGURED");
            row.put("severity", "MEDIUM");
            row.put("detail", "digest.daily and sla.breached cards will not deliver");
            items.add(row);
        }
        Map<String, Object> out = FortyPackSupport.out(items, tenantId,
                "Outbound webhook configuration gaps — set VULNSCAN_WEBHOOK_URL");
        out.put("webhookStatus", st);
        out.put("webhookConfig", cfg);
        out.put("limitHint", limit);
        return out;
    }

    /** 39) Board-ready risk narrative snippets. */
    public Map<String, Object> boardNarratives(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        Map<String, Object> score = postureScoreService.score(tenantId);
        Map<String, Object> sla = slaBreachedUnassigned(5, tenantId);
        Map<String, Object> stuck = stuckCampaigns(5, tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        items.add(Map.of(
                "kind", "POSTURE",
                "text", "Posture score " + score.get("score") + " (" + score.get("grade") + ").",
                "severity", "INFO"));
        items.add(Map.of(
                "kind", "SLA",
                "text", sla.get("count") + " SLA-breached findings remain unassigned.",
                "severity", num(sla.get("count")) > 0 ? "HIGH" : "INFO"));
        items.add(Map.of(
                "kind", "CAMPAIGNS",
                "text", stuck.get("count") + " remediation campaigns older than 14 days.",
                "severity", num(stuck.get("count")) > 0 ? "MEDIUM" : "INFO"));
        if (items.size() > cap) items = new ArrayList<>(items.subList(0, cap));
        Map<String, Object> out = FortyPackSupport.out(items, tenantId,
                "Board narrative snippets for exec digest — not a GRC product");
        out.put("postureScore", score.get("score"));
        out.put("grade", score.get("grade"));
        return out;
    }

    /** 40) Next-best-action queue. */
    public Map<String, Object> nextBestActions(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        Map<String, Object> sla = slaBreachedUnassigned(3, tenantId);
        Map<String, Object> kev = new LinkedHashMap<>();
        int kevN = 0;
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            if (!f.isKev()) continue;
            kevN++;
            if (kev.size() < 3) {
                // collect titles later
            }
        }
        if (num(sla.get("count")) > 0) {
            items.add(action("ASSIGN_SLA", "Assign owners to SLA-breached findings", "P0",
                    num(sla.get("count"))));
        }
        if (kevN > 0) {
            items.add(action("TICKET_KEV", "Open tickets for open KEV findings", "P0", kevN));
        }
        Map<String, Object> stuck = stuckCampaigns(3, tenantId);
        if (num(stuck.get("count")) > 0) {
            items.add(action("NUDGE_CAMPAIGN", "Close or reassign stuck remediation campaigns", "P1",
                    num(stuck.get("count"))));
        }
        Map<String, Object> wh = webhookGaps(1, tenantId);
        if (num(wh.get("count")) > 0) {
            items.add(action("CONFIGURE_WEBHOOK", "Configure outbound webhook for digest/SLA cards", "P2", 1));
        }
        if (items.isEmpty()) {
            items.add(action("MAINTAIN", "Keep inventory enrich + EDR sync continuous", "P3", 0));
        }
        if (items.size() > cap) items = new ArrayList<>(items.subList(0, cap));
        return FortyPackSupport.out(items, tenantId,
                "Ranked next-best-actions from Forty Pack signals — playbook hints only");
    }

    private static Map<String, Object> action(String code, String text, String priority, int metric) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("code", code);
        m.put("text", text);
        m.put("priority", priority);
        m.put("metric", metric);
        return m;
    }

    private static int num(Object o) {
        return o instanceof Number n ? n.intValue() : 0;
    }

    private List<FindingEntity> findings(UUID tenantId) {
        return tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);
    }

    private List<CloudAssetEntity> assets(UUID tenantId) {
        return tenantId == null ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }
}
