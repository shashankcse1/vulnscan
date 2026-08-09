package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.ops.AirGapKitCompletenessService;
import com.vulnscan.engine.ops.AuditLogExportService;
import com.vulnscan.engine.ops.CapsuleVerifyBatchDeepenService;
import com.vulnscan.engine.ops.FindingDedupeDeepenService;
import com.vulnscan.engine.ops.GoldenPathSlaBoardService;
import com.vulnscan.engine.ops.OperatorEvidenceBoardService;
import com.vulnscan.engine.ops.PolicyPackDriftService;
import com.vulnscan.engine.ops.PrometheusMetricsCatalogService;
import com.vulnscan.engine.ops.RateLimitAbuseBoardService;
import com.vulnscan.engine.ops.ReferenceKitSelfCheckService;
import com.vulnscan.engine.ops.TenantIsolationProbeService;
import com.vulnscan.engine.ops.WeekOpsCalendarDeepenService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 448–461 — Operator platform Phase 8 (reference/air-gap/audit/metrics/rate-limit/isolation/capsule/SLA/calendar/drift/dedupe/board). */
@RestController
public class OperatorPlatformPhase8Controller {

    private final ReferenceKitSelfCheckService referenceKitSelfCheckService;
    private final AirGapKitCompletenessService airGapKitCompletenessService;
    private final AuditLogExportService auditLogExportService;
    private final PrometheusMetricsCatalogService prometheusMetricsCatalogService;
    private final RateLimitAbuseBoardService rateLimitAbuseBoardService;
    private final TenantIsolationProbeService tenantIsolationProbeService;
    private final CapsuleVerifyBatchDeepenService capsuleVerifyBatchDeepenService;
    private final GoldenPathSlaBoardService goldenPathSlaBoardService;
    private final WeekOpsCalendarDeepenService weekOpsCalendarDeepenService;
    private final PolicyPackDriftService policyPackDriftService;
    private final FindingDedupeDeepenService findingDedupeDeepenService;
    private final OperatorEvidenceBoardService operatorEvidenceBoardService;

    public OperatorPlatformPhase8Controller(ReferenceKitSelfCheckService referenceKitSelfCheckService,
                                            AirGapKitCompletenessService airGapKitCompletenessService,
                                            AuditLogExportService auditLogExportService,
                                            PrometheusMetricsCatalogService prometheusMetricsCatalogService,
                                            RateLimitAbuseBoardService rateLimitAbuseBoardService,
                                            TenantIsolationProbeService tenantIsolationProbeService,
                                            CapsuleVerifyBatchDeepenService capsuleVerifyBatchDeepenService,
                                            GoldenPathSlaBoardService goldenPathSlaBoardService,
                                            WeekOpsCalendarDeepenService weekOpsCalendarDeepenService,
                                            PolicyPackDriftService policyPackDriftService,
                                            FindingDedupeDeepenService findingDedupeDeepenService,
                                            OperatorEvidenceBoardService operatorEvidenceBoardService) {
        this.referenceKitSelfCheckService = referenceKitSelfCheckService;
        this.airGapKitCompletenessService = airGapKitCompletenessService;
        this.auditLogExportService = auditLogExportService;
        this.prometheusMetricsCatalogService = prometheusMetricsCatalogService;
        this.rateLimitAbuseBoardService = rateLimitAbuseBoardService;
        this.tenantIsolationProbeService = tenantIsolationProbeService;
        this.capsuleVerifyBatchDeepenService = capsuleVerifyBatchDeepenService;
        this.goldenPathSlaBoardService = goldenPathSlaBoardService;
        this.weekOpsCalendarDeepenService = weekOpsCalendarDeepenService;
        this.policyPackDriftService = policyPackDriftService;
        this.findingDedupeDeepenService = findingDedupeDeepenService;
        this.operatorEvidenceBoardService = operatorEvidenceBoardService;
    }

    @PostMapping("/api/v1/ops/reference-kit/self-check")
    public Map<String, Object> referenceKit(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("referenceKitSelfCheck", referenceKitSelfCheckService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/airgap-kit/completeness")
    public Map<String, Object> airgapKit(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("airGapKitCompleteness", airGapKitCompletenessService.score(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/audit-log/export")
    public Map<String, Object> auditExport(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("auditLogExport", auditLogExportService.export(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/prometheus/catalog")
    public Map<String, Object> prometheusCatalog(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("prometheusMetricsCatalog", prometheusMetricsCatalogService.catalog(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/rate-limit/board")
    public Map<String, Object> rateLimitBoard(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("rateLimitAbuseBoard", rateLimitAbuseBoardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/tenant-isolation/probe")
    public Map<String, Object> isolationProbe(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tenantIsolationProbe", tenantIsolationProbeService.probe(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/capsules/verify-batch/deepen")
    public Map<String, Object> capsuleDeepen(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("capsuleVerifyBatchDeepen", capsuleVerifyBatchDeepenService.deepen(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/golden-path/sla/board")
    public Map<String, Object> goldenPathSla(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("goldenPathSlaBoard", goldenPathSlaBoardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/week-ops/calendar/deepen")
    public Map<String, Object> weekOpsCalendar(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("weekOpsCalendarDeepen", weekOpsCalendarDeepenService.deepen(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/policy-packs/drift")
    public Map<String, Object> policyDrift(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("policyPackDrift", policyPackDriftService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/findings/dedupe/deepen")
    public Map<String, Object> dedupeDeepen(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("findingDedupeDeepen", findingDedupeDeepenService.deepen(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/operator/board")
    public Map<String, Object> operatorBoard(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("operatorBoard", operatorEvidenceBoardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
