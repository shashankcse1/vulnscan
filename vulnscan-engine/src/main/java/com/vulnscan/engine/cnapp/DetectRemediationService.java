package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RemediationCampaignEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.ciem.CiemEntitlementService;
import com.vulnscan.engine.ticket.TicketingService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Wave 7/8/11 — fix campaign runner (DB-persisted), unused entitlement burn-down, image CVE fan-out,
 * DefectDojo-style campaign→ticket push.
 */
@Service
public class DetectRemediationService {

    private static final Pattern LAST_USED = Pattern.compile("\"lastUsed\"\\s*:\\s*\"([^\"]+)\"");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final FindingRepository findingRepository;
    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;
    private final CiemEntitlementService ciemEntitlementService;
    private final ImageAgentlessService imageAgentlessService;
    private final RemediationCampaignRepository campaignRepository;
    private final TicketingService ticketingService;

    public DetectRemediationService(FindingRepository findingRepository,
                                    CloudAssetRepository assetRepository,
                                    CloudAssetEdgeRepository edgeRepository,
                                    CiemEntitlementService ciemEntitlementService,
                                    ImageAgentlessService imageAgentlessService,
                                    RemediationCampaignRepository campaignRepository,
                                    TicketingService ticketingService) {
        this.findingRepository = findingRepository;
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
        this.ciemEntitlementService = ciemEntitlementService;
        this.imageAgentlessService = imageAgentlessService;
        this.campaignRepository = campaignRepository;
        this.ticketingService = ticketingService;
    }

    /** 4) List suggested fix campaigns (from open finding clusters). */
    public Map<String, Object> listCampaigns(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 50));
        Map<String, Map<String, Object>> suggested = new LinkedHashMap<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            String key = campaignKey(f);
            Map<String, Object> c = suggested.computeIfAbsent(key, k -> {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("key", k);
                row.put("title", campaignTitle(f));
                row.put("category", f.getCategory() == null ? "OTHER" : f.getCategory().name());
                row.put("packageName", f.getPackageName());
                row.put("findingIds", new ArrayList<String>());
                row.put("count", 0);
                row.put("maxRisk", 0);
                row.put("status", "SUGGESTED");
                return row;
            });
            @SuppressWarnings("unchecked")
            List<String> ids = (List<String>) c.get("findingIds");
            ids.add(f.getId().toString());
            c.put("count", ((Number) c.get("count")).intValue() + 1);
            c.put("maxRisk", Math.max(((Number) c.get("maxRisk")).intValue(), f.getRiskScore()));
        }
        List<Map<String, Object>> rows = new ArrayList<>(suggested.values());
        rows.sort((a, b) -> Integer.compare(
                ((Number) b.get("maxRisk")).intValue(),
                ((Number) a.get("maxRisk")).intValue()));
        if (rows.size() > cap) rows = new ArrayList<>(rows.subList(0, cap));

        List<Map<String, Object>> active = loadActiveCampaigns(tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("suggested", rows);
        out.put("active", active);
        out.put("suggestedCount", rows.size());
        out.put("activeCount", active.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Fix campaigns from open finding clusters (DB-persisted)");
        return out;
    }

    /** Create/activate a campaign from a suggested key or explicit finding IDs. */
    public Map<String, Object> createCampaign(Map<String, Object> body, UUID tenantId) {
        String key = body == null || body.get("key") == null ? null : body.get("key").toString();
        String assignee = body == null || body.get("assignee") == null ? null : body.get("assignee").toString();
        String title = body == null || body.get("title") == null ? null : body.get("title").toString();
        List<String> findingIds = new ArrayList<>();
        if (body != null && body.get("findingIds") instanceof List<?> list) {
            for (Object o : list) {
                if (o != null) findingIds.add(o.toString());
            }
        }
        if (findingIds.isEmpty() && key != null) {
            Map<String, Object> listed = listCampaigns(100, tenantId);
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> suggested = (List<Map<String, Object>>) listed.get("suggested");
            for (Map<String, Object> s : suggested) {
                if (key.equals(s.get("key"))) {
                    @SuppressWarnings("unchecked")
                    List<String> ids = (List<String>) s.get("findingIds");
                    findingIds.addAll(ids);
                    if (title == null) title = String.valueOf(s.get("title"));
                    break;
                }
            }
        }
        UUID id = UUID.randomUUID();
        RemediationCampaignEntity entity = new RemediationCampaignEntity();
        entity.setId(id);
        entity.setTenantId(tenantId);
        entity.setCampaignKey(key == null ? "manual-" + id : key);
        entity.setTitle(title == null ? entity.getCampaignKey() : title);
        entity.setStatus("OPEN");
        entity.setAssignee(assignee);
        entity.setPlaybookHint(playbookForKey(key));
        entity.setFindingIdsJson(toJson(findingIds));
        entity.setFindingCount(findingIds.size());
        entity.setCreatedAt(Instant.now());
        entity.setUpdatedAt(Instant.now());
        campaignRepository.save(entity);

        Map<String, Object> out = toView(entity);
        out.put("cue", "Campaign persisted — assign owner and track to FIXED");
        return out;
    }

    public Map<String, Object> updateCampaign(UUID id, Map<String, Object> body, UUID tenantId) {
        return campaignRepository.findById(id).map(entity -> {
            if (tenantId != null && entity.getTenantId() != null && !tenantId.equals(entity.getTenantId())) {
                return Map.<String, Object>of("error", "tenant mismatch", "id", id.toString());
            }
            if (body != null) {
                if (body.get("status") != null) entity.setStatus(body.get("status").toString());
                if (body.get("assignee") != null) entity.setAssignee(body.get("assignee").toString());
                if (body.get("title") != null) entity.setTitle(body.get("title").toString());
            }
            entity.setUpdatedAt(Instant.now());
            campaignRepository.save(entity);
            return toView(entity);
        }).orElse(Map.of("error", "campaign not found", "id", id.toString()));
    }

    /**
     * Wave 11 — DefectDojo engagement-style push: create a rollup ticket for the campaign,
     * then optionally ticket up to {@code maxFindings} member findings (jira|servicenow|local).
     */
    @Transactional
    public Map<String, Object> ticketCampaign(UUID id, Map<String, Object> body, UUID tenantId) {
        return campaignRepository.findById(id).map(entity -> {
            if (tenantId != null && entity.getTenantId() != null && !tenantId.equals(entity.getTenantId())) {
                return Map.<String, Object>of("error", "tenant mismatch", "id", id.toString());
            }
            String provider = body == null || body.get("provider") == null
                    ? null : body.get("provider").toString();
            String project = body == null || body.get("project") == null
                    ? null : body.get("project").toString();
            int maxFindings = 5;
            if (body != null && body.get("maxFindings") instanceof Number n) {
                maxFindings = Math.max(0, Math.min(n.intValue(), 25));
            }
            boolean pushMembers = body == null || !Boolean.FALSE.equals(body.get("pushFindings"));

            List<String> findingIds = parseIds(entity.getFindingIdsJson());
            StringBuilder desc = new StringBuilder();
            desc.append("VulnScan remediation campaign\n");
            desc.append("Key: ").append(entity.getCampaignKey()).append('\n');
            desc.append("Title: ").append(entity.getTitle()).append('\n');
            desc.append("Assignee: ").append(entity.getAssignee() == null ? "—" : entity.getAssignee()).append('\n');
            desc.append("Findings: ").append(entity.getFindingCount()).append('\n');
            desc.append("Playbook: ").append(entity.getPlaybookHint() == null ? "triage" : entity.getPlaybookHint()).append('\n');
            for (String fid : findingIds.stream().limit(15).toList()) {
                desc.append("- ").append(fid).append('\n');
            }

            Map<String, Object> epic = ticketingService.createSummaryTicket(
                    "[Campaign] " + (entity.getTitle() == null ? entity.getCampaignKey() : entity.getTitle()),
                    desc.toString(),
                    provider,
                    project);
            entity.setTicketKey(String.valueOf(epic.getOrDefault("ticketKey", "")));
            entity.setTicketUrl(String.valueOf(epic.getOrDefault("ticketUrl", "")));
            entity.setTicketProvider(String.valueOf(epic.getOrDefault("provider", provider == null ? "local" : provider)));
            entity.setUpdatedAt(Instant.now());
            campaignRepository.save(entity);

            List<Map<String, Object>> memberTickets = new ArrayList<>();
            if (pushMembers && maxFindings > 0) {
                int n = 0;
                for (String fid : findingIds) {
                    if (n >= maxFindings) break;
                    try {
                        UUID findingId = UUID.fromString(fid);
                        Map<String, Object> t = ticketingService.createTicket(findingId,
                                entity.getTicketProvider(), project);
                        memberTickets.add(t);
                        n++;
                    } catch (Exception ex) {
                        memberTickets.add(Map.of("findingId", fid, "error", String.valueOf(ex.getMessage())));
                    }
                }
            }

            Map<String, Object> out = toView(entity);
            out.put("campaignTicket", epic);
            out.put("memberTickets", memberTickets);
            out.put("memberTicketCount", memberTickets.size());
            out.put("cue", "DefectDojo-style campaign→ticket push (rollup + optional finding issues)");
            return out;
        }).orElse(Map.of("error", "campaign not found", "id", id.toString()));
    }

    /** Packages / CVEs preferred by a campaign (for Fix-PR prioritization). */
    public Set<String> campaignPreferredPackages(UUID campaignId) {
        Set<String> out = new LinkedHashSet<>();
        if (campaignId == null) return out;
        campaignRepository.findById(campaignId).ifPresent(entity -> {
            String key = entity.getCampaignKey() == null ? "" : entity.getCampaignKey();
            int sep = key.indexOf("::");
            if (sep > 0 && sep + 2 < key.length()) {
                out.add(key.substring(sep + 2).toLowerCase(Locale.ROOT));
            }
            for (String fid : parseIds(entity.getFindingIdsJson())) {
                try {
                    findingRepository.findById(UUID.fromString(fid)).ifPresent(f -> {
                        if (f.getPackageName() != null && !f.getPackageName().isBlank()) {
                            out.add(f.getPackageName().toLowerCase(Locale.ROOT));
                        }
                        if (f.getCveId() != null && !f.getCveId().isBlank()) {
                            out.add(f.getCveId().toLowerCase(Locale.ROOT));
                        }
                    });
                } catch (Exception ignored) {
                }
            }
        });
        return out;
    }

    public Map<String, Object> getCampaign(UUID id, UUID tenantId) {
        return campaignRepository.findById(id).map(entity -> {
            if (tenantId != null && entity.getTenantId() != null && !tenantId.equals(entity.getTenantId())) {
                return Map.<String, Object>of("error", "tenant mismatch", "id", id.toString());
            }
            return toView(entity);
        }).orElse(Map.of("error", "campaign not found", "id", id.toString()));
    }

    /** 8) Unused entitlement burn-down leaderboard. */
    public Map<String, Object> unusedEntitlementBurnDown(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 50));
        List<CloudAssetEntity> identities = ciemEntitlementService.listIdentityAssets(tenantId);
        Map<UUID, Integer> fanout = new LinkedHashMap<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            String rel = e.getRelation() == null ? "" : e.getRelation().toLowerCase(Locale.ROOT);
            if (!(rel.contains("can-access") || rel.contains("admin-of") || rel.contains("assumes"))) continue;
            fanout.merge(e.getFromAssetId(), 1, Integer::sum);
        }
        List<Map<String, Object>> rows = new ArrayList<>();
        int unusedAdmin = 0;
        for (CloudAssetEntity id : identities) {
            boolean unused = isUnused(id);
            boolean admin = isAdmin(id) || fanout.getOrDefault(id.getId(), 0) > 0
                    && (id.getName() != null && id.getName().toLowerCase(Locale.ROOT).contains("admin"));
            if (!unused) continue;
            if (admin) unusedAdmin++;
            int entitlements = fanout.getOrDefault(id.getId(), 0);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("assetId", id.getId().toString());
            row.put("name", id.getName());
            row.put("type", id.getAssetType());
            row.put("provider", id.getProvider());
            row.put("unused", true);
            row.put("adminEquivalent", admin);
            row.put("entitlementFanout", entitlements);
            row.put("burnDownAction", admin ? "REVOKE_ADMIN" : "DISABLE_OR_DELETE");
            row.put("severity", admin ? "CRITICAL" : "HIGH");
            row.put("score", Math.min(100, 40 + (admin ? 35 : 0) + Math.min(25, entitlements * 3)));
            rows.add(row);
        }
        rows.sort((a, b) -> Integer.compare(
                ((Number) b.get("score")).intValue(),
                ((Number) a.get("score")).intValue()));
        if (rows.size() > cap) rows = new ArrayList<>(rows.subList(0, cap));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("unusedIdentities", rows.size());
        out.put("unusedAdmin", unusedAdmin);
        out.put("items", rows);
        out.put("count", rows.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Unused entitlement burn-down (CIEM lastUsed / unused metadata)");
        return out;
    }

    /** 9) Image CVE → workload deploy fan-out. */
    public Map<String, Object> imageCveFanOut(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 50));
        Map<String, Object> summary = imageAgentlessService.summary(tenantId);
        List<CloudAssetEntity> assets = tenantId == null ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
        Map<UUID, CloudAssetEntity> byId = new LinkedHashMap<>();
        Set<UUID> ids = new LinkedHashSet<>();
        for (CloudAssetEntity a : assets) {
            byId.put(a.getId(), a);
            ids.add(a.getId());
        }
        Map<UUID, List<CloudAssetEntity>> imageToWorkloads = new LinkedHashMap<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            if (!"uses-image".equals(e.getRelation())) continue;
            if (!ids.contains(e.getFromAssetId()) || !ids.contains(e.getToAssetId())) continue;
            CloudAssetEntity wl = byId.get(e.getFromAssetId());
            imageToWorkloads.computeIfAbsent(e.getToAssetId(), k -> new ArrayList<>()).add(wl);
        }
        List<FindingEntity> findings = findings(tenantId);
        List<Map<String, Object>> rows = new ArrayList<>();
        int fanouts = 0;
        for (CloudAssetEntity img : assets) {
            if (!ImageIdentity.looksLikeImageAsset(img.getAssetType(), img.getExternalId(), img.getMetadataJson())) {
                continue;
            }
            List<CloudAssetEntity> wls = imageToWorkloads.getOrDefault(img.getId(), List.of());
            if (wls.isEmpty()) continue;
            List<FindingEntity> cves = new ArrayList<>();
            String dig = img.getExternalId() == null ? "" : img.getExternalId().toLowerCase(Locale.ROOT);
            String name = img.getName() == null ? "" : img.getName().toLowerCase(Locale.ROOT);
            for (FindingEntity f : findings) {
                if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
                if (f.getCategory() != FindingCategory.CVE && f.getCategory() != FindingCategory.SCA) continue;
                String loc = f.getLocation() == null ? "" : f.getLocation().toLowerCase(Locale.ROOT);
                String title = f.getTitle() == null ? "" : f.getTitle().toLowerCase(Locale.ROOT);
                if ((!dig.isBlank() && (loc.contains(dig) || title.contains(dig)))
                        || (!name.isBlank() && name.length() > 3 && (loc.contains(name) || title.contains(name)))
                        || (f.getComplianceTags() != null && f.getComplianceTags().contains("IMAGE_AGENTLESS"))) {
                    cves.add(f);
                }
            }
            // also include stamped critical images even without finding match
            String tags = img.getTagsJson() == null ? "" : img.getTagsJson().toLowerCase(Locale.ROOT);
            boolean stampedCrit = tags.contains("lastimageseverity\":\"critical")
                    || tags.contains("imagecvecount");
            if (cves.isEmpty() && !stampedCrit) continue;
            fanouts++;
            if (rows.size() >= cap) continue;
            int publicWl = (int) wls.stream().filter(CloudAssetEntity::isPublicExposure).count();
            int maxRisk = cves.stream().mapToInt(FindingEntity::getRiskScore).max().orElse(stampedCrit ? 80 : 50);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("imageId", img.getId().toString());
            row.put("image", img.getName());
            row.put("digest", img.getExternalId());
            row.put("workloadCount", wls.size());
            row.put("publicWorkloads", publicWl);
            row.put("cveCount", cves.size());
            row.put("workloads", wls.stream().limit(10).map(w -> w.getName() == null ? w.getId().toString() : w.getName()).toList());
            row.put("topCves", cves.stream().limit(5).map(f -> f.getCveId() == null ? f.getTitle() : f.getCveId()).toList());
            row.put("score", Math.min(100, maxRisk + publicWl * 5 + Math.min(20, wls.size() * 2)));
            row.put("severity", publicWl > 0 && maxRisk >= 70 ? "CRITICAL" : "HIGH");
            rows.add(row);
        }
        rows.sort((a, b) -> Integer.compare(
                ((Number) b.get("score")).intValue(),
                ((Number) a.get("score")).intValue()));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("fanOutCount", fanouts);
        out.put("imageAgentless", summary);
        out.put("items", rows);
        out.put("count", rows.size());
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Vulnerable image digest → workload deploy fan-out");
        return out;
    }

    private List<FindingEntity> findings(UUID tenantId) {
        return tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);
    }

    private static String campaignKey(FindingEntity f) {
        String cat = f.getCategory() == null ? "OTHER" : f.getCategory().name();
        String pkg = f.getPackageName() == null || f.getPackageName().isBlank()
                ? (f.getCveId() == null ? "general" : f.getCveId())
                : f.getPackageName();
        return cat + "::" + pkg;
    }

    private static String campaignTitle(FindingEntity f) {
        if (f.getPackageName() != null && !f.getPackageName().isBlank()) {
            return "Remediate " + f.getPackageName();
        }
        if (f.getCveId() != null) return "Remediate " + f.getCveId();
        return "Remediate " + (f.getCategory() == null ? "findings" : f.getCategory().name());
    }

    private static String playbookForKey(String key) {
        if (key == null) return "triage";
        if (key.startsWith("SECRET")) return "rotate-revoke";
        if (key.startsWith("CVE") || key.startsWith("SCA")) return "patch-upgrade";
        if (key.startsWith("AGENT")) return "deploy-agent";
        return "triage";
    }

    private List<Map<String, Object>> loadActiveCampaigns(UUID tenantId) {
        List<RemediationCampaignEntity> entities = tenantId == null
                ? campaignRepository.findTop50ByOrderByCreatedAtDesc()
                : campaignRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> active = new ArrayList<>();
        for (RemediationCampaignEntity e : entities) {
            if ("FIXED".equalsIgnoreCase(e.getStatus()) || "CLOSED".equalsIgnoreCase(e.getStatus())) continue;
            active.add(toView(e));
            if (active.size() >= 50) break;
        }
        return active;
    }

    private static Map<String, Object> toView(RemediationCampaignEntity e) {
        Map<String, Object> campaign = new LinkedHashMap<>();
        campaign.put("id", e.getId().toString());
        campaign.put("key", e.getCampaignKey());
        campaign.put("title", e.getTitle());
        campaign.put("status", e.getStatus());
        campaign.put("assignee", e.getAssignee());
        campaign.put("findingIds", parseIds(e.getFindingIdsJson()));
        campaign.put("findingCount", e.getFindingCount());
        campaign.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        campaign.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        campaign.put("tenantId", e.getTenantId() == null ? null : e.getTenantId().toString());
        campaign.put("playbookHint", e.getPlaybookHint());
        campaign.put("ticketKey", e.getTicketKey());
        campaign.put("ticketUrl", e.getTicketUrl());
        campaign.put("ticketProvider", e.getTicketProvider());
        return campaign;
    }

    private static String toJson(List<String> ids) {
        try {
            return MAPPER.writeValueAsString(ids);
        } catch (Exception e) {
            return "[]";
        }
    }

    @SuppressWarnings("unchecked")
    private static List<String> parseIds(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            return MAPPER.readValue(json, List.class);
        } catch (Exception e) {
            return List.of();
        }
    }

    private static boolean isUnused(CloudAssetEntity a) {
        String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson();
        if (meta.toLowerCase(Locale.ROOT).contains("\"unused\":true")) return true;
        Matcher m = LAST_USED.matcher(meta);
        if (!m.find()) return false;
        String v = m.group(1).toLowerCase(Locale.ROOT);
        return v.contains("never") || v.contains("null") || v.equals("n/a");
    }

    private static boolean isAdmin(CloudAssetEntity a) {
        String blob = ((a.getName() == null ? "" : a.getName()) + " "
                + (a.getTagsJson() == null ? "" : a.getTagsJson()) + " "
                + (a.getMetadataJson() == null ? "" : a.getMetadataJson())).toLowerCase(Locale.ROOT);
        return blob.contains("admin") || blob.contains("administratoraccess") || blob.contains("owner");
    }

    private static String tid(UUID tenantId) {
        return tenantId == null ? null : tenantId.toString();
    }
}
