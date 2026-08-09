package com.vulnscan.engine.finding;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 360 — Multi-feed matching provenance lite (Trivy/Grype/OSV agreement cues).
 * Groups findings by CVE/fingerprint and lists engines — not full DT multi-analyzer SaaS.
 */
@Service
public class MultiFeedProvenanceService {

    public static final String CUE =
            "Multi-feed provenance lite — engine agreement on CVE/fingerprint; not DT multi-analyzer SaaS";

    private final FindingRepository findingRepository;
    private final AuditService auditService;

    public MultiFeedProvenanceService(FindingRepository findingRepository, AuditService auditService) {
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int minEngines = intOr(body, "minEngines", 2);
        int limit = intOr(body, "limit", 50);
        String cveFilter = body == null || body.get("cveId") == null ? null
                : String.valueOf(body.get("cveId")).trim().toUpperCase(Locale.ROOT);

        Map<String, Agg> byKey = new LinkedHashMap<>();
        for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
            if (tenantId != null && f.getTenantId() != null && !tenantId.equals(f.getTenantId())) continue;
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN
                    && f.getStatus() != FindingStatus.FIXED) continue;
            String cve = f.getCveId() == null ? "" : f.getCveId().trim().toUpperCase(Locale.ROOT);
            if (cveFilter != null && !cveFilter.isEmpty() && !cveFilter.equals(cve)) continue;
            String key = !cve.isEmpty() ? cve
                    : (f.getFingerprint() == null ? f.getId().toString() : f.getFingerprint());
            Agg a = byKey.computeIfAbsent(key, k -> new Agg(k, cve));
            String engine = normalizeEngine(f.getEngineUsed(), f.getRawTool());
            a.engines.add(engine);
            a.findings++;
            if (f.getPackageName() != null) a.packages.add(f.getPackageName());
        }

        List<Map<String, Object>> multi = new ArrayList<>();
        List<Map<String, Object>> single = new ArrayList<>();
        int agreed = 0;
        for (Agg a : byKey.values()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("key", a.key);
            row.put("cveId", a.cve.isEmpty() ? null : a.cve);
            row.put("engines", a.engines);
            row.put("engineCount", a.engines.size());
            row.put("findingCount", a.findings);
            row.put("packages", a.packages.stream().limit(10).toList());
            row.put("agreement", a.engines.size() >= minEngines ? "MULTI" : "SINGLE");
            if (a.engines.size() >= minEngines) {
                agreed++;
                if (multi.size() < limit) multi.add(row);
            } else if (single.size() < limit) {
                single.add(row);
            }
        }

        if (!dryRun) {
            auditService.record("MULTI_FEED_PROVENANCE", actor, "FindingProvenance", "portfolio",
                    "multi=" + agreed + " keys=" + byKey.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("uniqueKeys", byKey.size());
        out.put("multiFeedCount", agreed);
        out.put("minEngines", minEngines);
        out.put("multiFeed", multi);
        out.put("singleFeedSamples", single);
        out.put("wave", 360);
        out.put("cue", CUE);
        out.put("euArticleTags", List.of("CRA-Art20"));
        return out;
    }

    private static String normalizeEngine(String engineUsed, String rawTool) {
        String s = (engineUsed != null && !engineUsed.isBlank()) ? engineUsed
                : (rawTool != null ? rawTool : "unknown");
        String lower = s.toLowerCase(Locale.ROOT);
        if (lower.contains("trivy")) return "trivy";
        if (lower.contains("grype")) return "grype";
        if (lower.contains("osv")) return "osv";
        if (lower.contains("semgrep")) return "semgrep";
        if (lower.contains("checkov")) return "checkov";
        if (lower.contains("import")) return "import";
        return s.length() > 40 ? s.substring(0, 40) : s;
    }

    private static int intOr(Map<String, Object> body, String key, int def) {
        if (body == null || body.get(key) == null) return def;
        try {
            return Integer.parseInt(String.valueOf(body.get(key)));
        } catch (Exception e) {
            return def;
        }
    }

    private static final class Agg {
        final String key;
        final String cve;
        final Set<String> engines = new LinkedHashSet<>();
        final Set<String> packages = new LinkedHashSet<>();
        int findings;

        Agg(String key, String cve) {
            this.key = key;
            this.cve = cve == null ? "" : cve;
        }
    }
}
