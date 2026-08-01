package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.HostVulnEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.HostVulnRepository;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Falcon Spotlight / VPR-inspired vulnerability prioritization: severity × EPSS × KEV ×
 * exposure × REACHABLE. Ranks existing findings — not a proprietary vuln DB.
 */
@Service
public class VulnPrioritizationService {

    private final FindingRepository findingRepository;
    private final HostVulnRepository hostVulnRepository;

    public VulnPrioritizationService(FindingRepository findingRepository,
                                     HostVulnRepository hostVulnRepository) {
        this.findingRepository = findingRepository;
        this.hostVulnRepository = hostVulnRepository;
    }

    public Map<String, Object> prioritized(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 100));
        List<FindingEntity> findings = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);
        List<HostVulnEntity> hostVulns = hostVulnRepository.findTop200ByOrderByCreatedAtDesc();

        List<Map<String, Object>> ranked = new ArrayList<>();
        int kevCount = 0;
        int reachableCount = 0;
        int publicCount = 0;

        for (FindingEntity f : findings) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            if (f.getCveId() == null && f.getSeverity() != Severity.CRITICAL && f.getSeverity() != Severity.HIGH) {
                // still include high-risk non-CVE later via riskScore floor
            }
            boolean reachable = isReachable(f);
            boolean kev = f.isKev();
            boolean pub = f.getExposure() == Exposure.PUBLIC;
            double epss = f.getEpss() == null ? 0.0 : f.getEpss();
            if (kev) kevCount++;
            if (reachable) reachableCount++;
            if (pub) publicCount++;

            int base = switch (f.getSeverity() == null ? Severity.INFO : f.getSeverity()) {
                case CRITICAL -> 70;
                case HIGH -> 50;
                case MEDIUM -> 30;
                case LOW -> 15;
                default -> 5;
            };
            int vpr = base
                    + (kev ? 25 : 0)
                    + (int) Math.round(epss * 20)
                    + (pub ? 15 : 0)
                    + (reachable ? 20 : 0)
                    + Math.min(15, f.getRiskScore() / 10);
            vpr = Math.min(100, vpr);

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("findingId", f.getId().toString());
            row.put("title", f.getTitle());
            row.put("cveId", f.getCveId());
            row.put("severity", f.getSeverity() == null ? "UNKNOWN" : f.getSeverity().name());
            row.put("epss", epss);
            row.put("kev", kev);
            row.put("reachable", reachable);
            row.put("exposure", f.getExposure() == null ? "UNKNOWN" : f.getExposure().name());
            row.put("packageName", f.getPackageName());
            row.put("location", f.getLocation());
            row.put("riskScore", f.getRiskScore());
            row.put("vpr", vpr);
            row.put("priority", vpr >= 85 ? "P0" : vpr >= 70 ? "P1" : vpr >= 50 ? "P2" : "P3");
            row.put("scanJobId", f.getScanJob() == null ? null : f.getScanJob().getId().toString());
            ranked.add(row);
        }

        // Host vulns from EDR Spotlight / Inspector bind
        for (HostVulnEntity hv : hostVulns) {
            String sev = hv.getSeverity() == null ? "MEDIUM" : hv.getSeverity().toUpperCase(Locale.ROOT);
            int base = sev.contains("CRIT") ? 65 : sev.contains("HIGH") ? 45 : 25;
            int vpr = Math.min(100, base + 10);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("findingId", null);
            row.put("hostVulnId", hv.getId().toString());
            row.put("title", hv.getCveId() == null ? "Host vulnerability" : hv.getCveId());
            row.put("cveId", hv.getCveId());
            row.put("severity", sev);
            row.put("epss", 0.0);
            row.put("kev", false);
            row.put("reachable", false);
            row.put("exposure", "HOST");
            row.put("packageName", hv.getProduct());
            row.put("location", hv.getHostname());
            row.put("riskScore", vpr);
            row.put("vpr", Math.min(100, vpr + (hv.isExploited() ? 15 : 0)));
            row.put("priority", ((Number) row.get("vpr")).intValue() >= 70 ? "P1" : "P2");
            row.put("exploited", hv.isExploited());
            row.put("source", "HOST_VULN");
            ranked.add(row);
        }

        ranked.sort((a, b) -> Integer.compare(
                ((Number) b.get("vpr")).intValue(),
                ((Number) a.get("vpr")).intValue()));
        if (ranked.size() > cap) ranked = new ArrayList<>(ranked.subList(0, cap));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("kevCount", kevCount);
        out.put("reachableCount", reachableCount);
        out.put("publicCount", publicCount);
        out.put("hostVulnSampled", hostVulns.size());
        out.put("vulnerabilities", ranked);
        out.put("count", ranked.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "VPR-style ranking: severity × EPSS × KEV × exposure × REACHABLE (+ host vulns)");
        return out;
    }

    private static boolean isReachable(FindingEntity f) {
        String tags = f.getComplianceTags() == null ? "" : f.getComplianceTags().toUpperCase(Locale.ROOT);
        String sub = f.getSubCategory() == null ? "" : f.getSubCategory().toUpperCase(Locale.ROOT);
        return tags.contains("REACHABLE") || sub.contains("REACHABLE");
    }
}
