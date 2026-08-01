package com.vulnscan.engine.engagement;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RemediationCampaignEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.finding.FindingRetestService;
import com.vulnscan.engine.notify.NotificationChannelService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 48 — remediation closure lite: engagement health/retest, campaign SLA + notify.
 * Control-plane depth only — not full DefectDojo Product/Engagement SaaS.
 */
@Service
public class RemediationClosureService {

    private final RemediationCampaignRepository campaignRepository;
    private final FindingRepository findingRepository;
    private final EngagementTreeService engagementTreeService;
    private final FindingRetestService findingRetestService;
    private final NotificationChannelService notificationChannelService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public RemediationClosureService(RemediationCampaignRepository campaignRepository,
                                     FindingRepository findingRepository,
                                     EngagementTreeService engagementTreeService,
                                     FindingRetestService findingRetestService,
                                     NotificationChannelService notificationChannelService,
                                     AuditService auditService) {
        this.campaignRepository = campaignRepository;
        this.findingRepository = findingRepository;
        this.engagementTreeService = engagementTreeService;
        this.findingRetestService = findingRetestService;
        this.notificationChannelService = notificationChannelService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> engagementHealth(UUID id) {
        RemediationCampaignEntity e = require(id);
        List<FindingEntity> findings = loadFindings(e);
        List<Map<String, Object>> tests = engagementTreeService.listTests(id);
        List<Map<String, Object>> endpoints = engagementTreeService.listEndpoints(id);

        int open = 0, fixed = 0, breached = 0, unassigned = 0, stale = 0;
        Instant now = Instant.now();
        Instant staleBefore = now.minusSeconds(14L * 24 * 3600);
        Map<String, Integer> bySeverity = new LinkedHashMap<>();
        for (FindingEntity f : findings) {
            FindingStatus st = f.getStatus();
            if (st == null || st == FindingStatus.OPEN) {
                open++;
                if (f.getAssignee() == null || f.getAssignee().isBlank()) unassigned++;
                if (f.isSlaBreached() || (f.getSlaDueAt() != null && f.getSlaDueAt().isBefore(now))) breached++;
                if (f.getLastSeen() != null && f.getLastSeen().isBefore(staleBefore)) stale++;
                String sev = f.getSeverity() == null ? "UNKNOWN" : f.getSeverity().name();
                bySeverity.merge(sev, 1, Integer::sum);
            } else if (st == FindingStatus.FIXED) {
                fixed++;
            }
        }

        String grade;
        if (breached > 0 || open >= 20) grade = "D";
        else if (open >= 10 || unassigned > 5) grade = "C";
        else if (open >= 3) grade = "B";
        else grade = "A";

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", e.getId().toString());
        out.put("title", e.getTitle());
        out.put("status", e.getStatus());
        out.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        out.put("assignee", e.getAssignee());
        out.put("ticketKey", e.getTicketKey());
        out.put("ticketUrl", e.getTicketUrl());
        out.put("grade", grade);
        out.put("tests", tests.size());
        out.put("endpoints", endpoints.size());
        out.put("findingCount", findings.size());
        out.put("open", open);
        out.put("fixed", fixed);
        out.put("slaBreached", breached);
        out.put("unassigned", unassigned);
        out.put("staleOpen", stale);
        out.put("bySeverity", bySeverity);
        out.put("unresolved", open);
        out.put("cue", "Engagement health roll-up — DefectDojo-style control plane, not SaaS DD");
        return out;
    }

    @Transactional
    public Map<String, Object> engagementRetest(UUID id, String actor) {
        RemediationCampaignEntity e = require(id);
        List<FindingEntity> findings = loadFindings(e);
        List<Map<String, Object>> results = new ArrayList<>();
        int cleared = 0, stillOpen = 0, errors = 0;
        for (FindingEntity f : findings) {
            if (results.size() >= 100) break;
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            try {
                Map<String, Object> r = findingRetestService.retest(f.getId(), actor);
                results.add(Map.of(
                        "findingId", f.getId().toString(),
                        "outcome", r.getOrDefault("outcome", "UNKNOWN"),
                        "status", r.getOrDefault("status", "")
                ));
                String outcome = String.valueOf(r.getOrDefault("outcome", ""));
                if (outcome.toUpperCase(Locale.ROOT).contains("FIXED")
                        || "FIXED".equalsIgnoreCase(String.valueOf(r.get("status")))) {
                    cleared++;
                } else {
                    stillOpen++;
                }
            } catch (Exception ex) {
                errors++;
                results.add(Map.of(
                        "findingId", f.getId().toString(),
                        "error", ex.getMessage() == null ? "retest failed" : ex.getMessage()
                ));
            }
        }
        e.setUpdatedAt(Instant.now());
        campaignRepository.save(e);
        auditService.record("ENGAGEMENT_RETEST", actor, "Engagement", id.toString(),
                "cleared=" + cleared + " open=" + stillOpen, e.getTenantId());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("engagementId", id.toString());
        out.put("retested", results.size());
        out.put("cleared", cleared);
        out.put("stillOpen", stillOpen);
        out.put("errors", errors);
        out.put("results", results);
        out.put("cue", "Bulk engagement retest — per-finding DefectDojo-style recheck");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> campaignSla(UUID id) {
        RemediationCampaignEntity e = require(id);
        List<FindingEntity> findings = loadFindings(e);
        Instant now = Instant.now();
        List<Map<String, Object>> items = new ArrayList<>();
        int breached = 0, dueSoon = 0, open = 0;
        Instant soon = now.plusSeconds(7L * 24 * 3600);
        for (FindingEntity f : findings) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            open++;
            boolean isBreached = f.isSlaBreached()
                    || (f.getSlaDueAt() != null && f.getSlaDueAt().isBefore(now));
            boolean soonFlag = !isBreached && f.getSlaDueAt() != null
                    && !f.getSlaDueAt().isAfter(soon);
            if (isBreached) breached++;
            if (soonFlag) dueSoon++;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("findingId", f.getId().toString());
            row.put("title", f.getTitle());
            row.put("severity", f.getSeverity() == null ? null : f.getSeverity().name());
            row.put("assignee", f.getAssignee() != null ? f.getAssignee() : e.getAssignee());
            row.put("slaDueAt", f.getSlaDueAt() == null ? null : f.getSlaDueAt().toString());
            row.put("slaBreached", isBreached);
            row.put("dueSoon", soonFlag);
            row.put("ticketState", e.getTicketKey() == null ? "NONE" : "LINKED");
            row.put("owner", f.getAssignee() != null ? f.getAssignee() : e.getAssignee());
            items.add(row);
            if (items.size() >= 100) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("campaignId", e.getId().toString());
        out.put("key", e.getCampaignKey());
        out.put("title", e.getTitle());
        out.put("status", e.getStatus());
        out.put("assignee", e.getAssignee());
        out.put("ticketKey", e.getTicketKey());
        out.put("ticketUrl", e.getTicketUrl());
        out.put("ticketProvider", e.getTicketProvider());
        out.put("openFindings", open);
        out.put("slaBreached", breached);
        out.put("dueSoon", dueSoon);
        out.put("items", items);
        out.put("risk", breached > 0 ? "elevated" : (dueSoon > 0 ? "watch" : "normal"));
        out.put("cue", "Campaign SLA view — due dates, breach risk, owners, ticket state");
        return out;
    }

    @Transactional
    public Map<String, Object> campaignNotify(UUID id, Map<String, Object> body, String actor) {
        RemediationCampaignEntity e = require(id);
        Map<String, Object> sla = campaignSla(id);
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        Map<String, Object> digest = new LinkedHashMap<>();
        digest.put("title", "Campaign SLA: " + (e.getTitle() == null ? e.getCampaignKey() : e.getTitle()));
        digest.put("campaignId", e.getId().toString());
        digest.put("key", e.getCampaignKey());
        digest.put("slaBreached", sla.get("slaBreached"));
        digest.put("dueSoon", sla.get("dueSoon"));
        digest.put("openFindings", sla.get("openFindings"));
        digest.put("assignee", e.getAssignee());
        digest.put("ticketKey", e.getTicketKey());
        digest.put("risk", sla.get("risk"));
        digest.put("items", sla.get("items"));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("campaignId", id.toString());
        out.put("dryRun", dryRun);
        out.put("digest", digest);
        if (dryRun) {
            out.put("sent", 0);
            out.put("cue", "Campaign notify dry-run — set dryRun=false to fan-out digest.sla");
            auditService.record("CAMPAIGN_NOTIFY_PLAN", actor, "Campaign", id.toString(),
                    "breached=" + sla.get("slaBreached"), e.getTenantId());
            return out;
        }
        Map<String, Object> sent = notificationChannelService.runDigest("sla", digest);
        out.put("sent", sent.getOrDefault("sent", 0));
        out.put("notify", sent);
        auditService.record("CAMPAIGN_NOTIFY", actor, "Campaign", id.toString(),
                "sent=" + out.get("sent"), e.getTenantId());
        out.put("cue", "Campaign SLA escalation digest sent via notification channels");
        return out;
    }

    private RemediationCampaignEntity require(UUID id) {
        return campaignRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Engagement/campaign not found"));
    }

    private List<FindingEntity> loadFindings(RemediationCampaignEntity e) {
        List<FindingEntity> out = new ArrayList<>();
        for (String fid : parseIds(e.getFindingIdsJson())) {
            try {
                findingRepository.findById(UUID.fromString(fid)).ifPresent(out::add);
            } catch (Exception ignored) {
            }
        }
        return out;
    }

    private List<String> parseIds(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            return mapper.readValue(json,
                    mapper.getTypeFactory().constructCollectionType(List.class, String.class));
        } catch (Exception e) {
            return List.of();
        }
    }
}
