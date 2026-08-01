package com.vulnscan.engine.cnapp;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.AsmExposureSnapshotEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RemediationCampaignEntity;
import com.vulnscan.core.entity.RepositoryEntity;
import com.vulnscan.core.entity.ScheduleEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.AsmExposureSnapshotRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.core.repository.RepositoryRepository;
import com.vulnscan.core.repository.ScheduleRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 24 Twenty Pack — program cues (16–20).
 */
@Service
public class TwentyProgramService {

    private final RemediationCampaignRepository campaignRepository;
    private final FindingRepository findingRepository;
    private final AsmExposureSnapshotRepository snapshotRepository;
    private final ScheduleRepository scheduleRepository;
    private final RepositoryRepository repositoryRepository;
    private final ApplicationRepository applicationRepository;
    private final ObjectMapper mapper = new ObjectMapper();

    public TwentyProgramService(RemediationCampaignRepository campaignRepository,
                                FindingRepository findingRepository,
                                AsmExposureSnapshotRepository snapshotRepository,
                                ScheduleRepository scheduleRepository,
                                RepositoryRepository repositoryRepository,
                                ApplicationRepository applicationRepository) {
        this.campaignRepository = campaignRepository;
        this.findingRepository = findingRepository;
        this.snapshotRepository = snapshotRepository;
        this.scheduleRepository = scheduleRepository;
        this.repositoryRepository = repositoryRepository;
        this.applicationRepository = applicationRepository;
    }

    /** 16) Open campaigns without ticket. */
    public Map<String, Object> campaignsWithoutTicket(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (RemediationCampaignEntity c : campaignRepository.findAll()) {
            if (tenantId != null && c.getTenantId() != null
                    && !TenantScope.normalize(tenantId).equals(c.getTenantId())) continue;
            String st = c.getStatus() == null ? "OPEN" : c.getStatus().toUpperCase(Locale.ROOT);
            if (st.contains("FIXED") || st.contains("CLOSED") || st.contains("DONE")) continue;
            if (c.getTicketKey() != null && !c.getTicketKey().isBlank()) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("campaignId", c.getId().toString());
            row.put("campaignKey", c.getCampaignKey());
            row.put("title", c.getTitle());
            row.put("status", c.getStatus());
            row.put("findingCount", c.getFindingCount());
            row.put("severity", "HIGH");
            row.put("reason", "open campaign without ticketKey");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Detect campaigns missing ticketKey — push ticket from Detect UI");
    }

    /** 17) Campaign vs finding status drift. */
    public Map<String, Object> campaignFindingStatusDrift(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        Map<UUID, FindingEntity> byId = new HashMap<>();
        for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
            byId.put(f.getId(), f);
        }
        List<Map<String, Object>> items = new ArrayList<>();
        for (RemediationCampaignEntity c : campaignRepository.findAll()) {
            if (tenantId != null && c.getTenantId() != null
                    && !TenantScope.normalize(tenantId).equals(c.getTenantId())) continue;
            String st = c.getStatus() == null ? "OPEN" : c.getStatus().toUpperCase(Locale.ROOT);
            if (st.contains("FIXED") || st.contains("CLOSED")) continue;
            List<UUID> ids = parseIds(c.getFindingIdsJson());
            int fixedMembers = 0;
            for (UUID id : ids) {
                FindingEntity f = byId.get(id);
                if (f != null && f.getStatus() == FindingStatus.FIXED) fixedMembers++;
            }
            if (fixedMembers == 0 || ids.isEmpty()) continue;
            if (fixedMembers < ids.size() && fixedMembers * 2 < ids.size()) continue; // need majority fixed
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("campaignId", c.getId().toString());
            row.put("campaignKey", c.getCampaignKey());
            row.put("campaignStatus", c.getStatus());
            row.put("findingCount", ids.size());
            row.put("fixedMembers", fixedMembers);
            row.put("severity", "MEDIUM");
            row.put("reason", "OPEN campaign with majority FIXED member findings — status drift");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Campaign status lagging behind FIXED findings — sync ticket status or close campaign");
    }

    /** 18) ASM risk rising surfaces across batches. */
    public Map<String, Object> asmRiskRisingSurfaces(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        Instant since = Instant.now().minus(Duration.ofDays(90));
        List<AsmExposureSnapshotEntity> rows = tenantId == null
                ? snapshotRepository.findByCapturedAtAfterOrderByCapturedAtDesc(since)
                : snapshotRepository.findByTenantIdAndCapturedAtAfterOrderByCapturedAtDesc(
                        TenantScope.normalize(tenantId), since);
        Map<UUID, List<AsmExposureSnapshotEntity>> byBatch = new LinkedHashMap<>();
        for (AsmExposureSnapshotEntity e : rows) {
            if (e.getBatchId() == null) continue;
            byBatch.computeIfAbsent(e.getBatchId(), k -> new ArrayList<>()).add(e);
        }
        List<UUID> order = new ArrayList<>(byBatch.keySet());
        List<Map<String, Object>> items = new ArrayList<>();
        if (order.size() >= 2) {
            Map<String, AsmExposureSnapshotEntity> newest = index(byBatch.get(order.get(0)));
            Map<String, AsmExposureSnapshotEntity> prev = index(byBatch.get(order.get(1)));
            for (Map.Entry<String, AsmExposureSnapshotEntity> en : newest.entrySet()) {
                AsmExposureSnapshotEntity n = en.getValue();
                AsmExposureSnapshotEntity o = prev.get(en.getKey());
                if (o == null) continue;
                if (n.getRiskScore() <= o.getRiskScore()) continue;
                if (items.size() >= cap) break;
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("assetId", n.getAssetId() == null ? null : n.getAssetId().toString());
                row.put("name", n.getAssetName());
                row.put("provider", n.getProvider());
                row.put("riskBefore", o.getRiskScore());
                row.put("riskAfter", n.getRiskScore());
                row.put("severity", n.getRiskScore() >= 70 ? "HIGH" : "MEDIUM");
                row.put("reason", "ASM risk score rising across consecutive snapshot batches");
                items.add(row);
            }
        }
        return TwentyPackSupport.out(items, tenantId,
                "Wave 23 ASM snapshots — rising riskScore between batches (analytics lite)");
    }

    /** 19) Hot repos without scan schedules. */
    public Map<String, Object> scheduleGapsForHotRepos(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<ScheduleEntity> schedules = scheduleRepository.findAll();
        List<Map<String, Object>> items = new ArrayList<>();
        for (RepositoryEntity r : repositoryRepository.findAll()) {
            int high = 0;
            for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
                if (tenantId != null && f.getTenantId() != null
                        && !TenantScope.normalize(tenantId).equals(f.getTenantId())) continue;
                if (f.getStatus() == FindingStatus.FIXED) continue;
                if (f.getSeverity() != Severity.HIGH && f.getSeverity() != Severity.CRITICAL) continue;
                String loc = f.getLocation() == null ? "" : f.getLocation();
                if (loc.contains(r.getName()) || (f.getTitle() != null && f.getTitle().contains(r.getName()))) {
                    high++;
                }
            }
            if (high <= 0) continue;
            boolean scheduled = false;
            for (ScheduleEntity s : schedules) {
                if (!s.isEnabled()) continue;
                String t = s.getTarget() == null ? "" : s.getTarget();
                if (t.contains(r.getName()) || (r.getCloneUrl() != null && t.contains(r.getCloneUrl()))
                        || (r.getHtmlUrl() != null && t.contains(r.getHtmlUrl()))) {
                    scheduled = true;
                    break;
                }
            }
            if (scheduled) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("repositoryId", r.getId().toString());
            row.put("name", r.getName());
            row.put("highCriticalOpen", high);
            row.put("severity", "HIGH");
            row.put("reason", "hot repo without matching enabled schedule");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Repositories with HIGH findings and no schedule target match — Schedules page");
    }

    /** 20) Apps without owner coverage. */
    public Map<String, Object> appsWithoutOwnerCoverage(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (ApplicationEntity app : applicationRepository.findAll()) {
            boolean noOwner = app.getOwners() == null || app.getOwners().isBlank();
            boolean noRepos = app.getRepositoryIds() == null || app.getRepositoryIds().isBlank();
            if (!noOwner && !noRepos && app.getRiskScore() < 50) continue;
            if (!noOwner && !noRepos) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("applicationId", app.getId().toString());
            row.put("name", app.getName());
            row.put("owners", app.getOwners());
            row.put("riskScore", app.getRiskScore());
            row.put("severity", noOwner ? "HIGH" : "MEDIUM");
            row.put("reason", noOwner ? "application missing owners" : "application missing linked repositories");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Applications missing owners or repository linkage — App detail program cue");
    }

    private Map<String, AsmExposureSnapshotEntity> index(List<AsmExposureSnapshotEntity> list) {
        Map<String, AsmExposureSnapshotEntity> m = new HashMap<>();
        for (AsmExposureSnapshotEntity e : list) {
            if (!e.isPublicExposure()) continue;
            String key = e.getAssetId() != null ? e.getAssetId().toString()
                    : (e.getProvider() + ":" + e.getAssetName());
            m.put(key, e);
        }
        return m;
    }

    private List<UUID> parseIds(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            List<String> raw = mapper.readValue(json, new TypeReference<>() {});
            List<UUID> out = new ArrayList<>();
            for (String s : raw) {
                try { out.add(UUID.fromString(s)); } catch (Exception ignored) {}
            }
            return out;
        } catch (Exception e) {
            return List.of();
        }
    }
}
