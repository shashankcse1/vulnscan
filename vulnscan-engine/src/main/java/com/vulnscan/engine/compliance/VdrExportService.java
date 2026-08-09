package com.vulnscan.engine.compliance;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.audit.AuditService;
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
 * Wave 351 — VDR (Vulnerability Disclosure Report) export lite for CRA Art.20/Art.11 cues.
 * Structural VDR-shaped JSON from open findings — not ENISA EVD / not notified-body.
 */
@Service
public class VdrExportService {

    public static final String CUE =
            "VDR export lite — finding-derived disclosure report cue; not ENISA EVD / not CSAF provider network";

    private final FindingRepository findingRepository;
    private final AuditService auditService;

    public VdrExportService(FindingRepository findingRepository, AuditService auditService) {
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> export(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String cveFilter = body == null || body.get("cveId") == null ? null
                : String.valueOf(body.get("cveId")).trim().toUpperCase(Locale.ROOT);
        String product = body == null || body.get("product") == null ? "vulnscan-portfolio"
                : String.valueOf(body.get("product")).trim();
        int limit = 50;
        if (body != null && body.get("limit") != null) {
            try {
                limit = Math.max(1, Math.min(200, Integer.parseInt(String.valueOf(body.get("limit")))));
            } catch (Exception ignored) {
            }
        }

        List<Map<String, Object>> vulns = new ArrayList<>();
        for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            String cve = f.getCveId() == null ? "" : f.getCveId().trim().toUpperCase(Locale.ROOT);
            if (cveFilter != null && !cveFilter.isEmpty() && !cveFilter.equals(cve)) continue;
            if (cve.isEmpty() && cveFilter != null) continue;
            Map<String, Object> v = new LinkedHashMap<>();
            v.put("cveId", cve.isEmpty() ? "VULNSCAN:" + f.getFingerprint() : cve);
            v.put("title", f.getTitle());
            v.put("severity", f.getSeverity() == null ? null : f.getSeverity().name());
            v.put("status", "under_investigation");
            v.put("packageName", f.getPackageName());
            v.put("packageVersion", f.getPackageVersion());
            v.put("findingId", f.getId().toString());
            v.put("fingerprint", f.getFingerprint());
            vulns.add(v);
            if (vulns.size() >= limit) break;
        }

        Map<String, Object> document = new LinkedHashMap<>();
        document.put("documentType", "VDR");
        document.put("specVersion", "vulnscan-vdr-lite-1");
        document.put("product", product);
        document.put("publisher", "VulnScan");
        document.put("publishedAt", Instant.now().toString());
        document.put("vulnerabilities", vulns);
        document.put("vulnerabilityCount", vulns.size());

        if (!dryRun) {
            auditService.record("VDR_EXPORT", actor, "VdrExport", product,
                    "vulns=" + vulns.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("document", document);
        out.put("vulnerabilityCount", vulns.size());
        out.put("euArticleTags", List.of("CRA-Art20", "CRA-Art11"));
        out.put("wave", 351);
        out.put("cue", CUE);
        return out;
    }
}
