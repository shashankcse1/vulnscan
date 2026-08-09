package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.AuthorityHandoffPackService;
import com.vulnscan.engine.compliance.ContinuousAssurancePulseService;
import com.vulnscan.engine.compliance.CounselHandoffPackService;
import com.vulnscan.engine.compliance.ReadinessTrendAssuranceService;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 501 — Continuous assurance evidence board for gate heuristics.
 * Aggregates ASSURANCE|COUNSEL|HANDOFF|TREND sensors — not SOAR / not ENISA.
 */
@Service
public class ContinuousAssuranceEvidenceBoardService {

    public static final String CUE =
            "Continuous assurance board lite — ASSURANCE|COUNSEL|HANDOFF|TREND cues; not SOAR / not ENISA";

    private final ContinuousAssurancePulseService pulseService;
    private final CounselHandoffPackService counselHandoffPackService;
    private final AuthorityHandoffPackService authorityHandoffPackService;
    private final ReadinessTrendAssuranceService readinessTrendAssuranceService;
    private final CapsuleHandoffVerifyService capsuleHandoffVerifyService;
    private final AuditService auditService;

    public ContinuousAssuranceEvidenceBoardService(ContinuousAssurancePulseService pulseService,
                                                   CounselHandoffPackService counselHandoffPackService,
                                                   AuthorityHandoffPackService authorityHandoffPackService,
                                                   ReadinessTrendAssuranceService readinessTrendAssuranceService,
                                                   CapsuleHandoffVerifyService capsuleHandoffVerifyService,
                                                   AuditService auditService) {
        this.pulseService = pulseService;
        this.counselHandoffPackService = counselHandoffPackService;
        this.authorityHandoffPackService = authorityHandoffPackService;
        this.readinessTrendAssuranceService = readinessTrendAssuranceService;
        this.capsuleHandoffVerifyService = capsuleHandoffVerifyService;
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        Map<String, Object> pulse = pulseService.evaluate(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> counsel = counselHandoffPackService.generate(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> authority = authorityHandoffPackService.generate(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> trend = readinessTrendAssuranceService.evaluate(Map.of("dryRun", true), tenantId, actor);
        Map<String, Object> capsule = capsuleHandoffVerifyService.verify(Map.of("dryRun", true), tenantId, actor);

        List<Map<String, Object>> sensors = new ArrayList<>();
        int totalFailed = 0;

        int aFail = Boolean.TRUE.equals(pulse.get("passed")) ? 0 : 1;
        sensors.add(sensor("assurance-pulse", pulse.get("wave"), aFail, "failed=" + pulse.get("failedCount")));
        totalFailed += aFail;

        int cFail = Boolean.TRUE.equals(counsel.get("passed")) ? 0 : 1;
        sensors.add(sensor("counsel-handoff", counsel.get("wave"), cFail, "failed=" + counsel.get("failedCount")));
        totalFailed += cFail;

        int hFail = Boolean.TRUE.equals(authority.get("passed")) && Boolean.TRUE.equals(capsule.get("passed")) ? 0 : 1;
        sensors.add(sensor("authority-capsule-handoff", authority.get("wave"), hFail,
                "authority=" + authority.get("passed") + " capsule=" + capsule.get("passed")));
        totalFailed += hFail;

        int tFail = Boolean.TRUE.equals(trend.get("passed")) ? 0 : 1;
        sensors.add(sensor("readiness-trend", trend.get("wave"), tFail, "failed=" + trend.get("failedCount")));
        totalFailed += tFail;

        if (!dryRun) {
            auditService.record("CONTINUOUS_ASSURANCE_BOARD", actor, "ContinuousAssuranceBoard", "board",
                    "sensors=" + sensors.size() + " failed=" + totalFailed, tenantId);
        }

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("assurancePassed", pulse.get("passed"));
        summary.put("counselPassed", counsel.get("passed"));
        summary.put("handoffPassed", Boolean.TRUE.equals(authority.get("passed"))
                && Boolean.TRUE.equals(capsule.get("passed")));
        summary.put("trendPassed", trend.get("passed"));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sensorCount", sensors.size());
        out.put("totalFailed", totalFailed);
        out.put("sensors", sensors);
        out.put("summary", summary);
        out.put("wave", 501);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> sensor(String id, Object wave, int failed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("wave", wave);
        m.put("failed", failed);
        m.put("detail", detail);
        return m;
    }
}
