package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.runtime.ContainerDriftService;
import com.vulnscan.engine.runtime.EbpfIngestContractService;
import com.vulnscan.engine.runtime.FalcoCiGateService;
import com.vulnscan.engine.runtime.OsqueryJobQueueService;
import com.vulnscan.engine.runtime.RuntimeAttackHeatmapService;
import com.vulnscan.engine.runtime.RuntimeEvidenceBoardService;
import com.vulnscan.engine.runtime.RuntimeIncidentTimelineService;
import com.vulnscan.engine.runtime.RuntimeJoinScoreService;
import com.vulnscan.engine.runtime.RuntimeKillChainService;
import com.vulnscan.engine.runtime.RuntimePlaybookTemplateService;
import com.vulnscan.engine.runtime.RuntimeStixExportService;
import com.vulnscan.engine.runtime.RuntimeSuppressionSyncService;
import com.vulnscan.engine.runtime.WazuhEvaluateService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 392–405 — Runtime Phase 4 (Wazuh/Falco CI/osquery jobs/joins/kill-chain/eBPF/drift/STIX/heatmap/timeline/board/playbooks). */
@RestController
public class RuntimePhase4Controller {

    private final WazuhEvaluateService wazuhEvaluateService;
    private final FalcoCiGateService falcoCiGateService;
    private final OsqueryJobQueueService osqueryJobQueueService;
    private final RuntimeJoinScoreService runtimeJoinScoreService;
    private final RuntimeKillChainService runtimeKillChainService;
    private final EbpfIngestContractService ebpfIngestContractService;
    private final ContainerDriftService containerDriftService;
    private final RuntimeSuppressionSyncService runtimeSuppressionSyncService;
    private final RuntimeStixExportService runtimeStixExportService;
    private final RuntimeAttackHeatmapService runtimeAttackHeatmapService;
    private final RuntimeIncidentTimelineService runtimeIncidentTimelineService;
    private final RuntimeEvidenceBoardService runtimeEvidenceBoardService;
    private final RuntimePlaybookTemplateService runtimePlaybookTemplateService;

    public RuntimePhase4Controller(WazuhEvaluateService wazuhEvaluateService,
                                   FalcoCiGateService falcoCiGateService,
                                   OsqueryJobQueueService osqueryJobQueueService,
                                   RuntimeJoinScoreService runtimeJoinScoreService,
                                   RuntimeKillChainService runtimeKillChainService,
                                   EbpfIngestContractService ebpfIngestContractService,
                                   ContainerDriftService containerDriftService,
                                   RuntimeSuppressionSyncService runtimeSuppressionSyncService,
                                   RuntimeStixExportService runtimeStixExportService,
                                   RuntimeAttackHeatmapService runtimeAttackHeatmapService,
                                   RuntimeIncidentTimelineService runtimeIncidentTimelineService,
                                   RuntimeEvidenceBoardService runtimeEvidenceBoardService,
                                   RuntimePlaybookTemplateService runtimePlaybookTemplateService) {
        this.wazuhEvaluateService = wazuhEvaluateService;
        this.falcoCiGateService = falcoCiGateService;
        this.osqueryJobQueueService = osqueryJobQueueService;
        this.runtimeJoinScoreService = runtimeJoinScoreService;
        this.runtimeKillChainService = runtimeKillChainService;
        this.ebpfIngestContractService = ebpfIngestContractService;
        this.containerDriftService = containerDriftService;
        this.runtimeSuppressionSyncService = runtimeSuppressionSyncService;
        this.runtimeStixExportService = runtimeStixExportService;
        this.runtimeAttackHeatmapService = runtimeAttackHeatmapService;
        this.runtimeIncidentTimelineService = runtimeIncidentTimelineService;
        this.runtimeEvidenceBoardService = runtimeEvidenceBoardService;
        this.runtimePlaybookTemplateService = runtimePlaybookTemplateService;
    }

    @PostMapping("/api/v1/integrations/wazuh/evaluate")
    public Map<String, Object> wazuhEval(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("wazuh", wazuhEvaluateService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/nis2/art21/evidence/from-wazuh")
    public Map<String, Object> wazuhArt21(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("wazuhArt21Evidence", wazuhEvaluateService.evidenceFromWazuh(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/integrations/falco/ci-gate/evaluate")
    public Map<String, Object> falcoCiGate(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("falcoCiGate", falcoCiGateService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/integrations/osquery/jobs")
    public Map<String, Object> osqueryEnqueue(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("osqueryJobs", osqueryJobQueueService.enqueue(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @GetMapping("/api/v1/integrations/osquery/jobs")
    public Map<String, Object> osqueryJobs() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return osqueryJobQueueService.list(AuthContext.tenantId());
    }

    @PostMapping("/api/v1/integrations/osquery/jobs/{id}/run")
    public Map<String, Object> osqueryRun(@PathVariable("id") String id,
                                          @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("osqueryJobRun", osqueryJobQueueService.run(
                id, body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/cnapp/runtime/join-scores")
    public Map<String, Object> joinScores(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("runtimeJoinScores", runtimeJoinScoreService.score(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/cnapp/runtime/kill-chain")
    public Map<String, Object> killChain(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("runtimeKillChain", runtimeKillChainService.build(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/runtime/ebpf/ingest")
    public Map<String, Object> ebpfIngest(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ebpfIngest", ebpfIngestContractService.ingest(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @GetMapping("/api/v1/runtime/ebpf/summary")
    public Map<String, Object> ebpfSummary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return ebpfIngestContractService.summary(AuthContext.tenantId());
    }

    @PostMapping("/api/v1/cnapp/runtime/container-drift")
    public Map<String, Object> containerDrift(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("containerDrift", containerDriftService.evaluate(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/cnapp/runtime/suppressions/sync")
    public Map<String, Object> suppressions(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("runtimeSuppressions", runtimeSuppressionSyncService.sync(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/cnapp/runtime/stix/export")
    public Map<String, Object> stixExport(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("runtimeStix", runtimeStixExportService.export(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/cnapp/runtime/attack-heatmap")
    public Map<String, Object> heatmap(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("runtimeAttackHeatmap", runtimeAttackHeatmapService.heatmap(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/cnapp/runtime/incident-timeline")
    public Map<String, Object> incidentTimeline(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("runtimeIncidentTimeline", runtimeIncidentTimelineService.timeline(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/cnapp/runtime/board")
    public Map<String, Object> runtimeBoard(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("runtimeBoard", runtimeEvidenceBoardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/compliance/nis2/art21/evidence/from-runtime-board")
    public Map<String, Object> art21FromBoard(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("runtimeArt21Evidence", runtimeEvidenceBoardService.evidenceFromBoard(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @GetMapping("/api/v1/cnapp/runtime/playbooks")
    public Map<String, Object> playbooks() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return runtimePlaybookTemplateService.list(AuthContext.tenantId());
    }

    @PostMapping("/api/v1/cnapp/runtime/playbooks/reload")
    public Map<String, Object> playbooksReload(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("runtimePlaybooks", runtimePlaybookTemplateService.reload(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
