package com.vulnscan.engine.tenant;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.AuditEventEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RemediationCampaignEntity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.entity.ScheduleEntity;
import com.vulnscan.core.entity.SuppressionEntity;
import com.vulnscan.core.entity.TenantEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.AuditEventRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.core.repository.ScheduleRepository;
import com.vulnscan.core.repository.SuppressionRepository;
import com.vulnscan.core.repository.TenantRepository;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 33 — tenant backup/export lite (NDJSON stream for DR / exit).
 */
@Service
public class TenantExportService {

    private final TenantRepository tenantRepository;
    private final ApplicationRepository applicationRepository;
    private final FindingRepository findingRepository;
    private final SuppressionRepository suppressionRepository;
    private final SbomRepository sbomRepository;
    private final RemediationCampaignRepository campaignRepository;
    private final ScheduleRepository scheduleRepository;
    private final AuditEventRepository auditEventRepository;
    private final ObjectMapper mapper = new ObjectMapper();

    public TenantExportService(TenantRepository tenantRepository,
                               ApplicationRepository applicationRepository,
                               FindingRepository findingRepository,
                               SuppressionRepository suppressionRepository,
                               SbomRepository sbomRepository,
                               RemediationCampaignRepository campaignRepository,
                               ScheduleRepository scheduleRepository,
                               AuditEventRepository auditEventRepository) {
        this.tenantRepository = tenantRepository;
        this.applicationRepository = applicationRepository;
        this.findingRepository = findingRepository;
        this.suppressionRepository = suppressionRepository;
        this.sbomRepository = sbomRepository;
        this.campaignRepository = campaignRepository;
        this.scheduleRepository = scheduleRepository;
        this.auditEventRepository = auditEventRepository;
    }

    public String exportNdjson(UUID tenantId) {
        TenantEntity tenant = tenantRepository.findById(tenantId)
                .orElseThrow(() -> new IllegalArgumentException("Tenant not found"));
        StringBuilder sb = new StringBuilder();
        try {
            sb.append(line("tenant", Map.of(
                    "id", tenant.getId().toString(),
                    "slug", tenant.getSlug(),
                    "name", tenant.getName() == null ? "" : tenant.getName(),
                    "exportedAt", Instant.now().toString()
            )));
            for (ApplicationEntity a : applicationRepository.findAll()) {
                if (a.getTenantId() != null && !tenantId.equals(a.getTenantId())) continue;
                sb.append(line("application", Map.of(
                        "id", a.getId().toString(),
                        "name", a.getName(),
                        "criticality", a.getCriticality() == null ? 3 : a.getCriticality(),
                        "riskScore", a.getRiskScore(),
                        "tags", a.getTags() == null ? "" : a.getTags()
                )));
            }
            for (FindingEntity f : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId)) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("id", f.getId().toString());
                row.put("title", f.getTitle());
                row.put("severity", f.getSeverity() == null ? null : f.getSeverity().name());
                row.put("status", f.getStatus() == null ? null : f.getStatus().name());
                row.put("fingerprint", f.getFingerprint());
                row.put("cveId", f.getCveId());
                row.put("riskScore", f.getRiskScore());
                sb.append(line("finding", row));
            }
            for (SuppressionEntity s : suppressionRepository.findAll()) {
                if (s.getTenantId() != null && !tenantId.equals(s.getTenantId())) continue;
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("id", s.getId().toString());
                row.put("fingerprint", s.getFingerprint());
                row.put("status", s.getStatus());
                row.put("reasonCode", s.getReasonCode() == null ? null : s.getReasonCode().name());
                row.put("ticket", s.getTicket());
                sb.append(line("suppression", row));
            }
            for (SbomEntity s : sbomRepository.findAll()) {
                if (s.getApplicationId() == null) continue;
                ApplicationEntity app = applicationRepository.findById(s.getApplicationId()).orElse(null);
                if (app == null) continue;
                if (app.getTenantId() != null && !tenantId.equals(app.getTenantId())) continue;
                sb.append(line("sbom", Map.of(
                        "id", s.getId().toString(),
                        "target", s.getTarget(),
                        "applicationId", s.getApplicationId().toString(),
                        "format", s.getFormat() == null ? "CycloneDX" : s.getFormat()
                )));
            }
            for (RemediationCampaignEntity c : campaignRepository.findByTenantIdOrderByCreatedAtDesc(tenantId)) {
                sb.append(line("engagement", Map.of(
                        "id", c.getId().toString(),
                        "key", c.getCampaignKey(),
                        "title", c.getTitle() == null ? "" : c.getTitle(),
                        "status", c.getStatus(),
                        "findingCount", c.getFindingCount()
                )));
            }
            for (ScheduleEntity sch : scheduleRepository.findAll()) {
                sb.append(line("schedule", Map.of(
                        "id", sch.getId().toString(),
                        "targetType", sch.getTargetType() == null ? "" : sch.getTargetType().name(),
                        "target", sch.getTarget() == null ? "" : sch.getTarget(),
                        "cron", sch.getCron() == null ? "" : sch.getCron()
                )));
            }
            for (AuditEventEntity e : auditEventRepository.findTop100ByTenantIdOrderByCreatedAtDesc(tenantId)) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("id", e.getId().toString());
                row.put("action", e.getAction());
                row.put("actor", e.getActor());
                row.put("resourceType", e.getResourceType());
                row.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
                sb.append(line("audit", row));
            }
        } catch (Exception e) {
            throw new IllegalStateException("Tenant export failed: " + e.getMessage(), e);
        }
        return sb.toString();
    }

    private String line(String type, Map<String, Object> data) throws Exception {
        Map<String, Object> wrap = new LinkedHashMap<>();
        wrap.put("type", type);
        wrap.put("data", data);
        return mapper.writeValueAsString(wrap) + "\n";
    }
}
