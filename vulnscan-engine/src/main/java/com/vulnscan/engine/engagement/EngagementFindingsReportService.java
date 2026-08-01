package com.vulnscan.engine.engagement;

import com.vulnscan.core.entity.EngagementEndpointEntity;
import com.vulnscan.core.entity.EngagementEndpointFindingEntity;
import com.vulnscan.core.entity.EngagementTestEntity;
import com.vulnscan.core.entity.EngagementTestFindingEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RemediationCampaignEntity;
import com.vulnscan.core.repository.EngagementEndpointFindingRepository;
import com.vulnscan.core.repository.EngagementEndpointRepository;
import com.vulnscan.core.repository.EngagementTestFindingRepository;
import com.vulnscan.core.repository.EngagementTestRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 62 — Engagement findings report (JSON / CSV lite), DefectDojo-style export.
 */
@Service
public class EngagementFindingsReportService {

    private final RemediationCampaignRepository campaignRepository;
    private final FindingRepository findingRepository;
    private final EngagementTestRepository testRepository;
    private final EngagementTestFindingRepository testFindingRepository;
    private final EngagementEndpointRepository endpointRepository;
    private final EngagementEndpointFindingRepository endpointFindingRepository;

    public EngagementFindingsReportService(RemediationCampaignRepository campaignRepository,
                                           FindingRepository findingRepository,
                                           EngagementTestRepository testRepository,
                                           EngagementTestFindingRepository testFindingRepository,
                                           EngagementEndpointRepository endpointRepository,
                                           EngagementEndpointFindingRepository endpointFindingRepository) {
        this.campaignRepository = campaignRepository;
        this.findingRepository = findingRepository;
        this.testRepository = testRepository;
        this.testFindingRepository = testFindingRepository;
        this.endpointRepository = endpointRepository;
        this.endpointFindingRepository = endpointFindingRepository;
    }

    public Map<String, Object> reportJson(UUID engagementId) {
        RemediationCampaignEntity eng = campaignRepository.findById(engagementId)
                .orElseThrow(() -> new IllegalArgumentException("Engagement not found"));
        List<Map<String, Object>> rows = buildRows(eng);
        Map<String, Long> bySeverity = new LinkedHashMap<>();
        Map<String, Long> byStatus = new LinkedHashMap<>();
        for (Map<String, Object> row : rows) {
            String sev = String.valueOf(row.getOrDefault("severity", "UNKNOWN"));
            String st = String.valueOf(row.getOrDefault("status", "UNKNOWN"));
            bySeverity.merge(sev, 1L, Long::sum);
            byStatus.merge(st, 1L, Long::sum);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("engagementId", engagementId.toString());
        out.put("title", eng.getTitle());
        out.put("format", "json");
        out.put("count", rows.size());
        out.put("bySeverity", bySeverity);
        out.put("byStatus", byStatus);
        out.put("testBindings", testFindingRepository.countByEngagementId(engagementId));
        out.put("endpointBindings", endpointFindingRepository.countByEngagementId(engagementId));
        out.put("findings", rows);
        out.put("cue", "DefectDojo-style engagement findings report (JSON)");
        return out;
    }

    public String reportCsv(UUID engagementId) {
        RemediationCampaignEntity eng = campaignRepository.findById(engagementId)
                .orElseThrow(() -> new IllegalArgumentException("Engagement not found"));
        List<Map<String, Object>> rows = buildRows(eng);
        StringBuilder sb = new StringBuilder();
        sb.append("findingId,title,severity,status,location,cveId,tests,endpoints\n");
        for (Map<String, Object> row : rows) {
            sb.append(csv(row.get("findingId"))).append(',')
                    .append(csv(row.get("title"))).append(',')
                    .append(csv(row.get("severity"))).append(',')
                    .append(csv(row.get("status"))).append(',')
                    .append(csv(row.get("location"))).append(',')
                    .append(csv(row.get("cveId"))).append(',')
                    .append(csv(joinList(row.get("tests")))).append(',')
                    .append(csv(joinList(row.get("endpoints")))).append('\n');
        }
        return sb.toString();
    }

    private List<Map<String, Object>> buildRows(RemediationCampaignEntity eng) {
        UUID engagementId = eng.getId();
        Set<UUID> findingIds = new LinkedHashSet<>();
        for (String raw : parseIds(eng.getFindingIdsJson())) {
            try {
                findingIds.add(UUID.fromString(raw));
            } catch (Exception ignored) {
            }
        }
        for (EngagementTestFindingEntity b : testFindingRepository.findByEngagementIdOrderByCreatedAtDesc(engagementId)) {
            findingIds.add(b.getFindingId());
        }
        for (EngagementEndpointFindingEntity b : endpointFindingRepository.findByEngagementIdOrderByCreatedAtDesc(engagementId)) {
            findingIds.add(b.getFindingId());
        }

        Map<UUID, String> testNames = new LinkedHashMap<>();
        for (EngagementTestEntity t : testRepository.findByEngagementIdOrderByCreatedAtDesc(engagementId)) {
            testNames.put(t.getId(), t.getName() == null ? t.getId().toString() : t.getName());
        }
        Map<UUID, String> endpointLabels = new LinkedHashMap<>();
        for (EngagementEndpointEntity ep : endpointRepository.findByEngagementIdOrderByCreatedAtDesc(engagementId)) {
            String method = ep.getMethod() == null ? "GET" : ep.getMethod();
            String host = ep.getHost() == null ? "" : ep.getHost();
            String path = ep.getPath() == null ? "/" : ep.getPath();
            endpointLabels.put(ep.getId(), method + " " + host + path);
        }

        Map<UUID, List<String>> testsByFinding = new LinkedHashMap<>();
        for (EngagementTestFindingEntity b : testFindingRepository.findByEngagementIdOrderByCreatedAtDesc(engagementId)) {
            testsByFinding.computeIfAbsent(b.getFindingId(), k -> new ArrayList<>())
                    .add(testNames.getOrDefault(b.getTestId(), b.getTestId().toString()));
        }
        Map<UUID, List<String>> endpointsByFinding = new LinkedHashMap<>();
        for (EngagementEndpointFindingEntity b : endpointFindingRepository.findByEngagementIdOrderByCreatedAtDesc(engagementId)) {
            endpointsByFinding.computeIfAbsent(b.getFindingId(), k -> new ArrayList<>())
                    .add(endpointLabels.getOrDefault(b.getEndpointId(), b.getEndpointId().toString()));
        }

        List<Map<String, Object>> rows = new ArrayList<>();
        for (UUID fid : findingIds) {
            FindingEntity f = findingRepository.findById(fid).orElse(null);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("findingId", fid.toString());
            if (f != null) {
                row.put("title", f.getTitle());
                row.put("severity", f.getSeverity() == null ? null : f.getSeverity().name());
                row.put("status", f.getStatus() == null ? null : f.getStatus().name());
                row.put("location", f.getLocation());
                row.put("cveId", f.getCveId());
            } else {
                row.put("title", null);
                row.put("severity", "UNKNOWN");
                row.put("status", "UNKNOWN");
                row.put("location", null);
                row.put("cveId", null);
            }
            row.put("tests", testsByFinding.getOrDefault(fid, List.of()));
            row.put("endpoints", endpointsByFinding.getOrDefault(fid, List.of()));
            rows.add(row);
        }
        rows.sort(Comparator
                .comparing((Map<String, Object> r) -> severityRank(String.valueOf(r.get("severity"))))
                .thenComparing(r -> String.valueOf(r.getOrDefault("title", ""))));
        return rows;
    }

    private static List<String> parseIds(String json) {
        List<String> out = new ArrayList<>();
        if (json == null || json.isBlank()) return out;
        String raw = json.trim();
        if (raw.startsWith("[")) {
            raw = raw.substring(1, raw.endsWith("]") ? raw.length() - 1 : raw.length());
        }
        for (String part : raw.split(",")) {
            String s = part.trim().replace("\"", "");
            if (!s.isBlank()) out.add(s);
        }
        return out;
    }

    private static int severityRank(String sev) {
        if (sev == null) return 99;
        return switch (sev.toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> 0;
            case "HIGH" -> 1;
            case "MEDIUM" -> 2;
            case "LOW" -> 3;
            case "INFO", "INFORMATIONAL" -> 4;
            default -> 50;
        };
    }

    private static String joinList(Object raw) {
        if (raw instanceof List<?> list) {
            return String.join("|", list.stream().map(String::valueOf).toList());
        }
        return raw == null ? "" : String.valueOf(raw);
    }

    private static String csv(Object v) {
        if (v == null) return "";
        String s = String.valueOf(v);
        if (s.contains(",") || s.contains("\"") || s.contains("\n")) {
            return "\"" + s.replace("\"", "\"\"") + "\"";
        }
        return s;
    }
}
