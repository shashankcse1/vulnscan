package com.vulnscan.engine.finding;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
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
import java.util.Map;
import java.util.UUID;

/**
 * Wave 345 — Branch / version scoped findings (SecObserve product-branch parity lite).
 * Reads branch + projectVersion from scan optionsJson; filters finding feed by scope.
 */
@Service
public class BranchScopedFindingsService {

    public static final String CUE =
            "Branch/version scoped findings lite — scan optionsJson branch/projectVersion; not full product-branch CMS";

    private final ScanJobRepository scanJobRepository;
    private final FindingRepository findingRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public BranchScopedFindingsService(ScanJobRepository scanJobRepository,
                                       FindingRepository findingRepository,
                                       AuditService auditService) {
        this.scanJobRepository = scanJobRepository;
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listByScope(Map<String, Object> body, UUID tenantId) {
        String branch = body == null || body.get("branch") == null ? null
                : String.valueOf(body.get("branch")).trim();
        String projectVersion = body == null || body.get("projectVersion") == null ? null
                : String.valueOf(body.get("projectVersion")).trim();
        UUID repositoryId = parseUuid(body == null ? null : body.get("repositoryId"));
        int limit = 50;
        if (body != null && body.get("limit") != null) {
            try {
                limit = Math.max(1, Math.min(200, Integer.parseInt(String.valueOf(body.get("limit")))));
            } catch (Exception ignored) {
            }
        }
        if ((branch == null || branch.isEmpty()) && (projectVersion == null || projectVersion.isEmpty())
                && repositoryId == null) {
            throw new IllegalArgumentException("branch, projectVersion, or repositoryId is required");
        }

        List<Map<String, Object>> items = new ArrayList<>();
        int matchedScans = 0;
        List<ScanJobEntity> scans = tenantId == null
                ? scanJobRepository.findAll()
                : scanJobRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        for (ScanJobEntity scan : scans) {
            if (repositoryId != null && !repositoryId.equals(scan.getRepositoryId())) continue;
            Scope scope = scopeOf(scan);
            if (branch != null && !branch.isEmpty()
                    && !branch.equalsIgnoreCase(nullToEmpty(scope.branch))) continue;
            if (projectVersion != null && !projectVersion.isEmpty()
                    && !projectVersion.equalsIgnoreCase(nullToEmpty(scope.projectVersion))) continue;
            if ((branch != null && !branch.isEmpty()) || (projectVersion != null && !projectVersion.isEmpty())) {
                // require at least one scope tag on the scan when filtering by scope
                if (scope.branch == null && scope.projectVersion == null) continue;
            }
            matchedScans++;
            for (FindingEntity f : findingRepository.findByScanJobId(scan.getId())) {
                if (items.size() >= limit) break;
                items.add(findingView(f, scope));
            }
            if (items.size() >= limit) break;
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("branch", branch);
        out.put("projectVersion", projectVersion);
        out.put("repositoryId", repositoryId == null ? null : repositoryId.toString());
        out.put("matchedScans", matchedScans);
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 345);
        out.put("cue", CUE);
        return out;
    }

    /** Tag a scan with branch/projectVersion in optionsJson (idempotent merge). */
    @Transactional
    public Map<String, Object> tagScan(UUID scanId, Map<String, Object> body, String actor) {
        ScanJobEntity scan = scanJobRepository.findById(scanId)
                .orElseThrow(() -> new IllegalArgumentException("Scan not found"));
        String branch = body == null || body.get("branch") == null ? null
                : String.valueOf(body.get("branch")).trim();
        String projectVersion = body == null || body.get("projectVersion") == null ? null
                : String.valueOf(body.get("projectVersion")).trim();
        try {
            JsonNode root = scan.getOptionsJson() == null || scan.getOptionsJson().isBlank()
                    ? mapper.createObjectNode()
                    : mapper.readTree(scan.getOptionsJson());
            var obj = root.isObject() ? (com.fasterxml.jackson.databind.node.ObjectNode) root
                    : mapper.createObjectNode();
            if (branch != null && !branch.isEmpty()) obj.put("branch", branch);
            if (projectVersion != null && !projectVersion.isEmpty()) obj.put("projectVersion", projectVersion);
            scan.setOptionsJson(mapper.writeValueAsString(obj));
            scanJobRepository.save(scan);
            auditService.record("SCAN_SCOPE_TAG", actor, "Scan", scanId.toString(),
                    "branch=" + branch + " projectVersion=" + projectVersion);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to tag scan scope: " + e.getMessage(), e);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scanId", scanId.toString());
        out.put("branch", branch);
        out.put("projectVersion", projectVersion);
        out.put("wave", 345);
        out.put("cue", CUE);
        return out;
    }

    private Scope scopeOf(ScanJobEntity scan) {
        Scope s = new Scope();
        if (scan.getOptionsJson() == null || scan.getOptionsJson().isBlank()) return s;
        try {
            JsonNode n = mapper.readTree(scan.getOptionsJson());
            if (n.hasNonNull("branch")) s.branch = n.get("branch").asText();
            if (n.hasNonNull("projectVersion")) s.projectVersion = n.get("projectVersion").asText();
            if (n.hasNonNull("ref") && s.branch == null) s.branch = n.get("ref").asText();
            if (n.hasNonNull("version") && s.projectVersion == null) s.projectVersion = n.get("version").asText();
        } catch (Exception ignored) {
        }
        return s;
    }

    private static Map<String, Object> findingView(FindingEntity f, Scope scope) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", f.getId().toString());
        m.put("title", f.getTitle());
        m.put("severity", f.getSeverity() == null ? null : f.getSeverity().name());
        m.put("status", f.getStatus() == null ? null : f.getStatus().name());
        m.put("fingerprint", f.getFingerprint());
        m.put("cveId", f.getCveId());
        m.put("branch", scope.branch);
        m.put("projectVersion", scope.projectVersion);
        m.put("scanJobId", f.getScanJob() == null ? null : f.getScanJob().getId().toString());
        return m;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    private static UUID parseUuid(Object o) {
        if (o == null) return null;
        try {
            return UUID.fromString(String.valueOf(o).trim());
        } catch (Exception e) {
            return null;
        }
    }

    private static final class Scope {
        String branch;
        String projectVersion;
    }
}
