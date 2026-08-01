package com.vulnscan.server.api;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Role;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.finding.FindingCommentService;
import com.vulnscan.engine.finding.FindingsQueryService;
import com.vulnscan.engine.orchestrator.RiskExplainService;
import com.vulnscan.engine.program.FindingProgramService;
import com.vulnscan.server.dto.FindingResponse;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/findings")
public class FindingFeedController {

    private final FindingRepository findingRepository;
    private final AuditService auditService;
    private final FindingProgramService findingProgramService;
    private final FindingCommentService findingCommentService;
    private final FindingsQueryService findingsQueryService;
    private final RiskExplainService riskExplainService;

    public FindingFeedController(FindingRepository findingRepository,
                                 AuditService auditService,
                                 FindingProgramService findingProgramService,
                                 FindingCommentService findingCommentService,
                                 FindingsQueryService findingsQueryService,
                                 RiskExplainService riskExplainService) {
        this.findingRepository = findingRepository;
        this.auditService = auditService;
        this.findingProgramService = findingProgramService;
        this.findingCommentService = findingCommentService;
        this.findingsQueryService = findingsQueryService;
        this.riskExplainService = riskExplainService;
    }

    /**
     * Findings feed: loads the top-200-by-risk (per tenant scope) and filters/paginates
     * in-memory. Filters (severity/category/reachable/status) are applied before {@code skip}/
     * {@code limit} so pagination reflects the filtered set, not the raw top-200. Backward
     * compatible by default (bare JSON array), with the filtered total exposed via the
     * {@code X-Total-Count} header; pass {@code envelope=true} to instead get
     * {@code {items,total,hasMore,page,limit}} in the body.
     */
    @GetMapping
    @Transactional(readOnly = true)
    public ResponseEntity<?> feed(@RequestParam(required = false) String severity,
                                  @RequestParam(required = false) String category,
                                  @RequestParam(required = false) Boolean reachable,
                                  @RequestParam(required = false) String status,
                                  @RequestParam(required = false) String q,
                                  @RequestParam(defaultValue = "100") int limit,
                                  @RequestParam(required = false) Integer offset,
                                  @RequestParam(required = false) Integer page,
                                  @RequestParam(defaultValue = "false") boolean envelope) {
        AuthContext.requireAtLeast(Role.VIEWER);
        int capped = Math.min(Math.max(limit, 1), 200);
        // `offset` wins when both are given; `page` (0-based) is a convenience alias (page * limit).
        int skip = offset != null ? Math.max(0, offset)
                : page != null ? Math.max(0, page) * capped : 0;
        FindingStatus statusFilter = parseStatus(status);
        if (status != null && !status.isBlank() && statusFilter == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "status must be OPEN|FIXED|ACCEPTED|FALSE_POSITIVE");
        }
        UUID tenantId = AuthContext.tenantId();
        List<FindingEntity> top = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);
        var parsedQ = findingsQueryService.parse(q);
        List<FindingEntity> filtered = top.stream()
                .filter(f -> severity == null || severity.isBlank()
                        || (f.getSeverity() != null && f.getSeverity().name().equalsIgnoreCase(severity)))
                .filter(f -> category == null || category.isBlank()
                        || (f.getCategory() != null
                        && f.getCategory().name().equalsIgnoreCase(category.toUpperCase(Locale.ROOT))))
                .filter(f -> reachable == null || !reachable || isReachable(f))
                .filter(f -> statusFilter == null || f.getStatus() == statusFilter)
                .filter(f -> findingsQueryService.matches(f, parsedQ))
                .toList();
        List<FindingResponse> page0 = filtered.stream()
                .skip(skip)
                .limit(capped)
                .map(FindingResponse::from)
                .toList();

        if (envelope) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("items", page0);
            body.put("total", filtered.size());
            body.put("hasMore", skip + page0.size() < filtered.size());
            body.put("page", page != null ? Math.max(0, page) : skip / Math.max(1, capped));
            body.put("limit", capped);
            body.put("q", q);
            return ResponseEntity.ok().header("X-Total-Count", String.valueOf(filtered.size())).body(body);
        }
        return ResponseEntity.ok().header("X-Total-Count", String.valueOf(filtered.size())).body(page0);
    }

    /** Wave 38 — structured query alias (same semantics as {@code ?q=}). */
    @PostMapping("/query")
    @Transactional(readOnly = true)
    public ResponseEntity<?> query(@RequestBody Map<String, Object> body) {
        String q = body == null || body.get("q") == null ? "" : String.valueOf(body.get("q"));
        int limit = 100;
        if (body != null && body.get("limit") instanceof Number n) limit = n.intValue();
        return feed(null, null, null, null, q, limit, null, null, true);
    }

    private static FindingStatus parseStatus(String status) {
        if (status == null || status.isBlank()) return null;
        try {
            return FindingStatus.valueOf(status.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** Mirrors the UI's client-side "Reachable only" heuristic (complianceTags/subCategory contain REACHABLE). */
    private static boolean isReachable(FindingEntity f) {
        String blob = ((f.getComplianceTags() == null ? "" : f.getComplianceTags()) + "|"
                + (f.getSubCategory() == null ? "" : f.getSubCategory())).toUpperCase(Locale.ROOT);
        return blob.contains("REACHABLE");
    }

    @PostMapping("/{id}/assign")
    @Transactional
    public FindingResponse assign(@PathVariable UUID id, @RequestBody Map<String, String> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        FindingEntity f = requireVisibleFinding(id);
        String assignee = body.get("assignee");
        if (assignee == null || assignee.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "assignee is required");
        }
        f.setAssignee(assignee.trim());
        f.setOwnerHint("manual → " + f.getAssignee());
        findingRepository.save(f);
        auditService.record("FINDING_ASSIGNED", AuthContext.subject(), "Finding", id.toString(),
                f.getAssignee(), AuthContext.tenantId());
        return FindingResponse.from(f);
    }

    @PostMapping("/{id}/status")
    public FindingResponse setStatus(@PathVariable UUID id, @RequestBody Map<String, String> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        requireVisibleFinding(id);
        FindingStatus status;
        try {
            status = FindingStatus.valueOf(body.getOrDefault("status", "").trim().toUpperCase(Locale.ROOT));
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "status must be OPEN|FIXED|ACCEPTED|FALSE_POSITIVE");
        }
        return FindingResponse.from(findingProgramService.setStatus(id, status, AuthContext.subject()));
    }

    @PostMapping("/bulk-assign")
    public Map<String, Object> bulkAssign(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        List<UUID> ids = visibleIds(body);
        return findingProgramService.bulkAssign(ids, String.valueOf(body.getOrDefault("assignee", "")), AuthContext.subject());
    }

    /** Wave 34 — DefectDojo-style finding comments. */
    @GetMapping("/{id}/comments")
    public List<Map<String, Object>> comments(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return findingCommentService.listComments(id);
    }

    @PostMapping("/{id}/comments")
    public Map<String, Object> addComment(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        String text = body == null || body.get("body") == null ? "" : String.valueOf(body.get("body"));
        return findingCommentService.addComment(id, text, AuthContext.subject(), AuthContext.tenantId());
    }

    @GetMapping("/{id}/activity")
    public Map<String, Object> activity(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return findingCommentService.activity(id);
    }

    /** Wave 31 — DefectDojo-style bulk status triage. */
    @PostMapping("/bulk-status")
    public Map<String, Object> bulkStatus(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        List<UUID> ids = visibleIds(body);
        FindingStatus status;
        try {
            status = FindingStatus.valueOf(String.valueOf(body.getOrDefault("status", "")).trim().toUpperCase(Locale.ROOT));
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "status must be OPEN|FIXED|ACCEPTED|FALSE_POSITIVE");
        }
        return findingProgramService.bulkStatus(ids, status, AuthContext.subject());
    }

    /** Wave 43 — reopen closed findings. */
    @PostMapping("/bulk-reopen")
    public Map<String, Object> bulkReopen(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        List<UUID> ids = visibleIds(body);
        boolean clearAssignee = body != null && Boolean.parseBoolean(String.valueOf(body.getOrDefault("clearAssignee", "false")));
        return findingProgramService.bulkReopen(ids, clearAssignee, AuthContext.subject());
    }

    /** Wave 43 — risk score factor explain. */
    @GetMapping("/{id}/risk-explain")
    public Map<String, Object> riskExplain(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        requireVisibleFinding(id);
        return riskExplainService.explain(id);
    }

    @GetMapping(value = "/export.csv", produces = "text/csv")
    public ResponseEntity<String> exportCsv(@RequestParam(required = false) String severity,
                                            @RequestParam(required = false) String status,
                                            @RequestParam(defaultValue = "500") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        String csv = findingProgramService.exportCsv(severity, status, limit);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"findings.csv\"")
                .contentType(MediaType.parseMediaType("text/csv"))
                .body(csv);
    }

    @GetMapping("/duplicates")
    public Map<String, Object> duplicates(@RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return findingProgramService.listDuplicates(limit);
    }

    @PostMapping("/merge")
    public Map<String, Object> merge(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        String fingerprint = body == null ? null : String.valueOf(body.getOrDefault("fingerprint", ""));
        UUID keepId = null;
        if (body != null && body.get("keepId") != null && !String.valueOf(body.get("keepId")).isBlank()) {
            keepId = UUID.fromString(String.valueOf(body.get("keepId")));
        }
        FindingStatus others = FindingStatus.FIXED;
        if (body != null && body.get("othersStatus") != null) {
            try {
                others = FindingStatus.valueOf(String.valueOf(body.get("othersStatus")).trim().toUpperCase(Locale.ROOT));
            } catch (Exception e) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "othersStatus must be FIXED|ACCEPTED|FALSE_POSITIVE");
            }
        }
        return findingProgramService.mergeDuplicates(fingerprint, keepId, others, AuthContext.subject());
    }

    private List<UUID> visibleIds(Map<String, Object> body) {
        List<String> rawIds = body != null && body.get("ids") instanceof List<?> l
                ? l.stream().map(String::valueOf).toList() : List.of();
        List<UUID> ids = rawIds.stream().map(UUID::fromString).toList();
        UUID tenantId = AuthContext.tenantId();
        if (tenantId != null) {
            ids = ids.stream()
                    .filter(id -> findingRepository.findById(id)
                            .map(f -> TenantScope.visible(f.getTenantId(), tenantId))
                            .orElse(false))
                    .toList();
        }
        return ids;
    }

    private FindingEntity requireVisibleFinding(UUID id) {
        FindingEntity f = findingRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "finding not found"));
        if (!TenantScope.visible(f.getTenantId(), AuthContext.tenantId())) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "finding not found");
        }
        return f;
    }
}
