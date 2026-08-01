package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.AuditEventEntity;
import com.vulnscan.core.entity.ComplianceSnapshotEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RemediationCampaignEntity;
import com.vulnscan.core.entity.TenantEntity;
import com.vulnscan.core.repository.AuditEventRepository;
import com.vulnscan.core.repository.ComplianceSnapshotRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.core.repository.TenantRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 25 Next-20 Pack — program cues (16–20).
 */
@Service
public class Next20ProgramService {

    private final ComplianceSnapshotRepository complianceSnapshotRepository;
    private final RemediationCampaignRepository campaignRepository;
    private final FindingRepository findingRepository;
    private final AuditEventRepository auditEventRepository;
    private final TenantRepository tenantRepository;

    public Next20ProgramService(ComplianceSnapshotRepository complianceSnapshotRepository,
                                RemediationCampaignRepository campaignRepository,
                                FindingRepository findingRepository,
                                AuditEventRepository auditEventRepository,
                                TenantRepository tenantRepository) {
        this.complianceSnapshotRepository = complianceSnapshotRepository;
        this.campaignRepository = campaignRepository;
        this.findingRepository = findingRepository;
        this.auditEventRepository = auditEventRepository;
        this.tenantRepository = tenantRepository;
    }

    /** 16) Compliance pack score regressions. */
    public Map<String, Object> complianceDriftRegressions(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        Map<String, List<ComplianceSnapshotEntity>> byPack = new LinkedHashMap<>();
        for (ComplianceSnapshotEntity s : complianceSnapshotRepository.findTop200ByOrderByCapturedAtDesc()) {
            if (tenantId != null && s.getTenantId() != null
                    && !TenantScope.normalize(tenantId).equals(s.getTenantId())) continue;
            byPack.computeIfAbsent(s.getPackId() == null ? "?" : s.getPackId(), k -> new ArrayList<>()).add(s);
        }
        List<Map<String, Object>> items = new ArrayList<>();
        for (Map.Entry<String, List<ComplianceSnapshotEntity>> e : byPack.entrySet()) {
            List<ComplianceSnapshotEntity> list = e.getValue();
            if (list.size() < 2) continue;
            ComplianceSnapshotEntity newest = list.get(0);
            ComplianceSnapshotEntity prev = list.get(1);
            if (newest.getScore() >= prev.getScore() && newest.getFailCount() <= prev.getFailCount()) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("packId", newest.getPackId());
            row.put("packName", newest.getPackName());
            row.put("scoreBefore", prev.getScore());
            row.put("scoreAfter", newest.getScore());
            row.put("failBefore", prev.getFailCount());
            row.put("failAfter", newest.getFailCount());
            row.put("severity", "HIGH");
            row.put("reason", "compliance pack score/fail-count worsened vs prior snapshot");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Compliance snapshot regressions — warehouse lite, not continuous auditor SaaS");
    }

    /** 17) Open campaigns without assignee. */
    public Map<String, Object> campaignsUnassigned(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (RemediationCampaignEntity c : campaignRepository.findAll()) {
            if (tenantId != null && c.getTenantId() != null
                    && !TenantScope.normalize(tenantId).equals(c.getTenantId())) continue;
            String st = c.getStatus() == null ? "OPEN" : c.getStatus().toUpperCase(Locale.ROOT);
            if (st.contains("FIXED") || st.contains("CLOSED") || st.contains("DONE")) continue;
            if (c.getAssignee() != null && !c.getAssignee().isBlank()) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("campaignId", c.getId().toString());
            row.put("campaignKey", c.getCampaignKey());
            row.put("title", c.getTitle());
            row.put("status", c.getStatus());
            row.put("ticketKey", c.getTicketKey());
            row.put("severity", "HIGH");
            row.put("reason", "open campaign with blank assignee");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Detect campaigns missing assignee — triage ownership cue");
    }

    /** 18) SLA-breached open findings. */
    public Map<String, Object> findingsSlaBreached(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
            if (tenantId != null && f.getTenantId() != null
                    && !TenantScope.normalize(tenantId).equals(f.getTenantId())) continue;
            if (f.getStatus() == FindingStatus.FIXED || f.getStatus() == FindingStatus.ACCEPTED) continue;
            if (!f.isSlaBreached()) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = FortyPackSupport.baseFinding(f);
            row.put("slaDueAt", f.getSlaDueAt() == null ? null : f.getSlaDueAt().toString());
            row.put("reason", "SLA breached on open finding");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Open findings with slaBreached=true — Risk/SLA program cue");
    }

    /** 19) Recent ticket sync failure audits. */
    public Map<String, Object> auditTicketSyncFailures(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        List<AuditEventEntity> events = tenantId == null
                ? auditEventRepository.findTop100ByOrderByCreatedAtDesc()
                : auditEventRepository.findTop100ByTenantIdOrderByCreatedAtDesc(TenantScope.normalize(tenantId));
        for (AuditEventEntity e : events) {
            String action = e.getAction() == null ? "" : e.getAction().toUpperCase(Locale.ROOT);
            String detail = e.getDetails() == null ? "" : e.getDetails().toLowerCase(Locale.ROOT);
            boolean ticket = action.contains("TICKET");
            boolean fail = action.contains("FAIL") || detail.contains("fail") || detail.contains("error")
                    || detail.contains("unauthorized") || detail.contains("invalid");
            if (!ticket || !fail) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("auditId", e.getId() == null ? null : e.getId().toString());
            row.put("action", e.getAction());
            row.put("resourceType", e.getResourceType());
            row.put("resourceId", e.getResourceId());
            row.put("detail", e.getDetails());
            row.put("at", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
            row.put("severity", "MEDIUM");
            row.put("reason", "ticket sync / comment audit failure cue");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Audit trail ticket failures — Wave 17/24 webhook ops cue");
    }

    /** 20) Orphan findings (no tenant) when tenants exist. */
    public Map<String, Object> multiTenantOrphanFindings(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<TenantEntity> tenants = tenantRepository.findAll();
        List<Map<String, Object>> items = new ArrayList<>();
        if (tenants.isEmpty()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("severity", "INFO");
            row.put("reason", "no tenants configured — orphan check N/A (single-tenant VPC default)");
            row.put("tenantCount", 0);
            items.add(row);
            return TwentyPackSupport.out(items, tenantId,
                    "Soft-tenant orphan scan skipped — create tenants to enable");
        }
        for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
            if (f.getTenantId() != null) continue;
            if (f.getStatus() == FindingStatus.FIXED) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = FortyPackSupport.baseFinding(f);
            row.put("reason", "finding missing tenant_id while tenants exist");
            items.add(row);
        }
        Map<String, Object> out = TwentyPackSupport.out(items, tenantId,
                "Findings without tenant_id in multi-tenant deploy — soft-tenant hygiene cue");
        out.put("tenantCount", tenants.size());
        return out;
    }
}
