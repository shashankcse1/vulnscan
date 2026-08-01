package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.RemediationCampaignEntity;
import com.vulnscan.core.entity.RepositoryEntity;
import com.vulnscan.core.entity.ScheduleEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.core.repository.RepositoryRepository;
import com.vulnscan.core.repository.ScheduleRepository;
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

/** Wave 26 Plus-20 — program cues (16–20). */
@Service
public class Plus20ProgramService {

    private final RemediationCampaignRepository campaignRepository;
    private final ApplicationRepository applicationRepository;
    private final ScheduleRepository scheduleRepository;
    private final RepositoryRepository repositoryRepository;

    public Plus20ProgramService(RemediationCampaignRepository campaignRepository,
                                ApplicationRepository applicationRepository,
                                ScheduleRepository scheduleRepository,
                                RepositoryRepository repositoryRepository) {
        this.campaignRepository = campaignRepository;
        this.applicationRepository = applicationRepository;
        this.scheduleRepository = scheduleRepository;
        this.repositoryRepository = repositoryRepository;
    }

    /** 16) Open campaigns older than 14d. */
    public Map<String, Object> campaignsOverdue(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        Instant cut = Instant.now().minus(Duration.ofDays(14));
        List<Map<String, Object>> items = new ArrayList<>();
        for (RemediationCampaignEntity c : campaignRepository.findAll()) {
            if (tenantId != null && c.getTenantId() != null
                    && !TenantScope.normalize(tenantId).equals(c.getTenantId())) continue;
            String st = c.getStatus() == null ? "OPEN" : c.getStatus().toUpperCase(Locale.ROOT);
            if (st.contains("FIXED") || st.contains("CLOSED") || st.contains("DONE")) continue;
            Instant ref = c.getUpdatedAt() != null ? c.getUpdatedAt() : c.getCreatedAt();
            if (ref != null && ref.isAfter(cut)) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("campaignId", c.getId().toString());
            row.put("campaignKey", c.getCampaignKey());
            row.put("title", c.getTitle());
            row.put("status", c.getStatus());
            row.put("assignee", c.getAssignee());
            row.put("updatedAt", ref == null ? null : ref.toString());
            row.put("severity", "HIGH");
            row.put("reason", "open campaign stale ≥14d");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Stale open remediation campaigns — Detect program cue");
    }

    /** 17) High riskScore applications. */
    public Map<String, Object> highRiskApplications(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (ApplicationEntity app : applicationRepository.findAll()) {
            if (app.getRiskScore() < 70) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("applicationId", app.getId().toString());
            row.put("name", app.getName());
            row.put("owners", app.getOwners());
            row.put("riskScore", app.getRiskScore());
            row.put("severity", app.getRiskScore() >= 85 ? "CRITICAL" : "HIGH");
            row.put("reason", "application riskScore ≥ 70");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Applications with elevated riskScore rollup — App detail cue");
    }

    /** 18) Enabled schedules with never-run. */
    public Map<String, Object> schedulesNeverRun(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        Instant old = Instant.now().minus(Duration.ofDays(7));
        List<Map<String, Object>> items = new ArrayList<>();
        for (ScheduleEntity s : scheduleRepository.findAll()) {
            if (!s.isEnabled()) continue;
            if (s.getLastRunAt() != null) continue;
            if (s.getCreatedAt() != null && s.getCreatedAt().isAfter(old)) continue; // grace for new
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("scheduleId", s.getId().toString());
            row.put("cron", s.getCron());
            row.put("targetType", s.getTargetType() == null ? null : s.getTargetType().name());
            row.put("target", s.getTarget());
            row.put("createdAt", s.getCreatedAt() == null ? null : s.getCreatedAt().toString());
            row.put("severity", "MEDIUM");
            row.put("reason", "enabled schedule never executed");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Enabled schedules with null lastRunAt — Schedules reliability cue");
    }

    /** 19) Repositories never scanned. */
    public Map<String, Object> reposNeverScanned(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (RepositoryEntity r : repositoryRepository.findAll()) {
            if (r.getLastScannedAt() != null) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("repositoryId", r.getId().toString());
            row.put("name", r.getName());
            row.put("provider", r.getProvider() == null ? null : r.getProvider().name());
            row.put("owners", r.getOwners());
            row.put("lastDiscoveredAt", r.getLastDiscoveredAt() == null ? null : r.getLastDiscoveredAt().toString());
            row.put("severity", "HIGH");
            row.put("reason", "repository discovered but never scanned");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Repos with null lastScannedAt — coverage cue");
    }

    /** 20) Campaigns with ticket but still OPEN >7d (stale ticketed). */
    public Map<String, Object> ticketedCampaignsStale(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        Instant cut = Instant.now().minus(Duration.ofDays(7));
        List<Map<String, Object>> items = new ArrayList<>();
        for (RemediationCampaignEntity c : campaignRepository.findAll()) {
            if (tenantId != null && c.getTenantId() != null
                    && !TenantScope.normalize(tenantId).equals(c.getTenantId())) continue;
            if (c.getTicketKey() == null || c.getTicketKey().isBlank()) continue;
            String st = c.getStatus() == null ? "OPEN" : c.getStatus().toUpperCase(Locale.ROOT);
            if (st.contains("FIXED") || st.contains("CLOSED") || st.contains("DONE")) continue;
            Instant ref = c.getUpdatedAt() != null ? c.getUpdatedAt() : c.getCreatedAt();
            if (ref != null && ref.isAfter(cut)) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("campaignId", c.getId().toString());
            row.put("campaignKey", c.getCampaignKey());
            row.put("ticketKey", c.getTicketKey());
            row.put("status", c.getStatus());
            row.put("assignee", c.getAssignee());
            row.put("severity", "MEDIUM");
            row.put("reason", "ticketed campaign still open/stale ≥7d — nudge ticket sync");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Ticketed but stale open campaigns — Wave 17/24 ticket sync follow-up");
    }
}
