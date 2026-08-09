package com.vulnscan.engine.ci;

import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 408 — PR annotation bot lite (inline SARIF/Check annotations).
 * dryRun default — not GHAS PR UX / not live forge write without confirm.
 */
@Service
public class CiPrAnnotateService {

    public static final String CUE =
            "CI PR annotate lite — Check/SARIF annotation cues; not GHAS PR UX / dryRun default";

    private final ScanJobRepository scanJobRepository;
    private final FindingRepository findingRepository;
    private final CiDecorateService ciDecorateService;
    private final AuditService auditService;

    public CiPrAnnotateService(ScanJobRepository scanJobRepository,
                               FindingRepository findingRepository,
                               CiDecorateService ciDecorateService,
                               AuditService auditService) {
        this.scanJobRepository = scanJobRepository;
        this.findingRepository = findingRepository;
        this.ciDecorateService = ciDecorateService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> annotate(UUID scanId, Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int limit = 40;
        if (body != null && body.get("limit") != null) {
            try {
                limit = Math.max(1, Math.min(100, Integer.parseInt(String.valueOf(body.get("limit")))));
            } catch (Exception ignored) {
            }
        }

        ScanJobEntity job = scanId == null ? null : scanJobRepository.findById(scanId).orElse(null);
        List<FindingEntity> findings = scanId == null ? List.of() : findingRepository.findByScanJobId(scanId);

        List<Map<String, Object>> annotations = new ArrayList<>();
        for (FindingEntity f : findings) {
            if (annotations.size() >= limit) break;
            String loc = f.getLocation() == null ? "" : f.getLocation();
            if (loc.isBlank() && f.getTitle() == null) continue;
            Map<String, Object> a = new LinkedHashMap<>();
            a.put("path", pathFrom(loc));
            a.put("start_line", lineFrom(loc));
            a.put("annotation_level", level(f.getSeverity() == null ? null : f.getSeverity().name()));
            a.put("title", f.getTitle());
            a.put("message", f.getDescription() == null ? f.getTitle() : f.getDescription());
            a.put("findingId", f.getId().toString());
            annotations.add(a);
        }
        if (annotations.isEmpty()) {
            annotations.add(Map.of(
                    "path", "src/main/java/App.java",
                    "start_line", 1,
                    "annotation_level", "warning",
                    "title", "seed annotation — run a CODE scan for live lines",
                    "message", "CI annotate lite seed cue"));
        }

        Map<String, Object> decoratePlan = Map.of();
        if (scanId != null && job != null) {
            Map<String, Object> req = new LinkedHashMap<>();
            if (body != null) req.putAll(body);
            req.putIfAbsent("dryRun", true);
            req.putIfAbsent("provider", "github");
            try {
                decoratePlan = ciDecorateService.decorate(scanId, req, actor);
            } catch (Exception ignored) {
            }
        }

        if (!dryRun) {
            auditService.record("CI_PR_ANNOTATE", actor, "CiPrAnnotate",
                    scanId == null ? null : scanId.toString(),
                    "annotations=" + annotations.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("scanId", scanId == null ? null : scanId.toString());
        out.put("annotationCount", annotations.size());
        out.put("annotations", annotations);
        out.put("decoratePlan", decoratePlan.isEmpty() ? null : Map.of(
                "passed", decoratePlan.get("passed"),
                "provider", decoratePlan.get("provider"),
                "wave", decoratePlan.get("wave")));
        out.put("wave", 408);
        out.put("cue", CUE);
        return out;
    }

    private static String pathFrom(String loc) {
        if (loc == null || loc.isBlank()) return "unknown";
        int colon = loc.indexOf(':');
        return colon > 0 ? loc.substring(0, colon) : loc;
    }

    private static int lineFrom(String loc) {
        if (loc == null) return 1;
        int colon = loc.lastIndexOf(':');
        if (colon < 0 || colon + 1 >= loc.length()) return 1;
        try {
            return Integer.parseInt(loc.substring(colon + 1).replaceAll("[^0-9].*", ""));
        } catch (Exception e) {
            return 1;
        }
    }

    private static String level(String sev) {
        if (sev == null) return "notice";
        return switch (sev.toUpperCase(Locale.ROOT)) {
            case "CRITICAL", "HIGH" -> "failure";
            case "MEDIUM" -> "warning";
            default -> "notice";
        };
    }
}
