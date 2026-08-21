package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.compliance.RuntimeCdrContinuityService;
import com.vulnscan.engine.ops.RuntimeCdrContinuityEvidenceBoardService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 1416–1429 — Runtime/CDR Continuity Phase 25. */
@RestController
public class RuntimeCdrContinuityPhase25Controller {

    private final RuntimeCdrContinuityService continuityService;
    private final RuntimeCdrContinuityEvidenceBoardService boardService;

    public RuntimeCdrContinuityPhase25Controller(RuntimeCdrContinuityService continuityService,
                                                 RuntimeCdrContinuityEvidenceBoardService boardService) {
        this.continuityService = continuityService;
        this.boardService = boardService;
    }

    @PostMapping("/api/v1/compliance/runtime/wazuh/art21-bridge")
    public Map<String, Object> wazuh(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("runtimeWazuhArt21Bridge", continuityService.wazuhArt21Bridge(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/runtime/falco/rule-ci-gate")
    public Map<String, Object> falco(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("runtimeFalcoRuleCiGate", continuityService.falcoRuleCiGate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/runtime/osquery/job-queue")
    public Map<String, Object> osquery(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("runtimeOsqueryJobQueue", continuityService.osqueryJobQueue(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/runtime/finding/join-confidence")
    public Map<String, Object> join(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("runtimeFindingJoin", continuityService.runtimeFindingJoin(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/runtime/kill-chain/process-image-cve")
    public Map<String, Object> killChain(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("runtimeProcessImageCveKillChain", continuityService.processImageCveKillChain(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/runtime/ebpf/sensor-contract")
    public Map<String, Object> ebpf(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("runtimeEbpfSensorContract", continuityService.ebpfSensorContract(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/runtime/drift/container-sbom")
    public Map<String, Object> drift(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("runtimeContainerDriftSbom", continuityService.containerDriftSbom(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/runtime/stix/taxii-export")
    public Map<String, Object> stix(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("runtimeStixTaxiiExport", continuityService.stixTaxiiExport(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/runtime/mitre/attack-heatmap")
    public Map<String, Object> attck(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("runtimeMitreAttackHeatmap", continuityService.mitreAttackHeatmap(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/runtime/incident/timeline-builder")
    public Map<String, Object> timeline(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("runtimeIncidentTimelineBuilder", continuityService.incidentTimelineBuilder(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/compliance/runtime/cdr/playbook-templates")
    public Map<String, Object> playbooks(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap("runtimeCdrPlaybookTemplates", continuityService.cdrPlaybookTemplates(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/api/v1/ops/runtime-cdr/board")
    public Map<String, Object> board(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap("runtimeCdrContinuityBoard", boardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
    }

    private static Map<String, Object> wrap(String key, Map<String, Object> value) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(key, value);
        return out;
    }
}
