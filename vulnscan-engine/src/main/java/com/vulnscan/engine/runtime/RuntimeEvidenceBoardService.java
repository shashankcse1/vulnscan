package com.vulnscan.engine.runtime;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.Nis2Art21MeasuresService;
import com.vulnscan.engine.external.FalcoEvaluateService;
import com.vulnscan.engine.external.OsqueryEvaluateService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 403 — Unified runtime evidence board → NIS2 Art.21.
 * Aggregates Falco/osquery/Wazuh/eBPF/drift cues — not Falcon/Sysdig console SaaS.
 */
@Service
public class RuntimeEvidenceBoardService {

    public static final String CUE =
            "Runtime evidence board lite — multi-sensor Art.21 cues; not Falcon/Sysdig console SaaS / not ENISA";

    private final ObjectProvider<FalcoEvaluateService> falcoProvider;
    private final ObjectProvider<OsqueryEvaluateService> osqueryProvider;
    private final ObjectProvider<WazuhEvaluateService> wazuhProvider;
    private final ObjectProvider<EbpfIngestContractService> ebpfProvider;
    private final ObjectProvider<ContainerDriftService> driftProvider;
    private final ObjectProvider<FalcoCiGateService> falcoGateProvider;
    private final ObjectProvider<Nis2Art21MeasuresService> art21Provider;
    private final AuditService auditService;

    public RuntimeEvidenceBoardService(ObjectProvider<FalcoEvaluateService> falcoProvider,
                                       ObjectProvider<OsqueryEvaluateService> osqueryProvider,
                                       ObjectProvider<WazuhEvaluateService> wazuhProvider,
                                       ObjectProvider<EbpfIngestContractService> ebpfProvider,
                                       ObjectProvider<ContainerDriftService> driftProvider,
                                       ObjectProvider<FalcoCiGateService> falcoGateProvider,
                                       ObjectProvider<Nis2Art21MeasuresService> art21Provider,
                                       AuditService auditService) {
        this.falcoProvider = falcoProvider;
        this.osqueryProvider = osqueryProvider;
        this.wazuhProvider = wazuhProvider;
        this.ebpfProvider = ebpfProvider;
        this.driftProvider = driftProvider;
        this.falcoGateProvider = falcoGateProvider;
        this.art21Provider = art21Provider;
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> sensors = new ArrayList<>();
        int totalFailed = 0;

        FalcoEvaluateService falco = falcoProvider.getIfAvailable();
        if (falco != null) {
            Map<String, Object> ev = falco.evaluate(Map.of("dryRun", true, "forceSeed", true), tenantId, actor);
            int failed = intVal(ev.get("failed"));
            totalFailed += failed;
            sensors.add(sensor("falco", ev.get("wave"), failed, ev.get("mode")));
        }
        OsqueryEvaluateService osquery = osqueryProvider.getIfAvailable();
        if (osquery != null) {
            Map<String, Object> ev = osquery.evaluate(Map.of("dryRun", true, "forceSeed", true), tenantId, actor);
            int failed = intVal(ev.get("failed"));
            totalFailed += failed;
            sensors.add(sensor("osquery", ev.get("wave"), failed, "catalog-eval"));
        }
        WazuhEvaluateService wazuh = wazuhProvider.getIfAvailable();
        if (wazuh != null) {
            Map<String, Object> ev = wazuh.evaluate(Map.of("dryRun", true, "forceSeed", true), tenantId, actor);
            int failed = intVal(ev.get("failed"));
            totalFailed += failed;
            sensors.add(sensor("wazuh", ev.get("wave"), failed, ev.get("mode")));
        }
        EbpfIngestContractService ebpf = ebpfProvider.getIfAvailable();
        if (ebpf != null) {
            Map<String, Object> sum = ebpf.summary(tenantId);
            int failed = intVal(sum.get("count"));
            // eBPF events are informational — count as soft signal
            sensors.add(sensor("ebpf", sum.get("wave"), Math.min(failed, 3), "contract"));
            totalFailed += Math.min(failed, 3);
        }
        ContainerDriftService drift = driftProvider.getIfAvailable();
        if (drift != null) {
            Map<String, Object> ev = drift.evaluate(Map.of("dryRun", true), tenantId, actor);
            int failed = intVal(ev.get("driftCount"));
            totalFailed += failed;
            sensors.add(sensor("container-drift", ev.get("wave"), failed, "sbom-compare"));
        }
        FalcoCiGateService gate = falcoGateProvider.getIfAvailable();
        if (gate != null) {
            Map<String, Object> ev = gate.evaluate(
                    Map.of("dryRun", true, "maxCritical", 999, "maxHigh", 999), tenantId, actor);
            sensors.add(sensor("falco-ci-gate", ev.get("wave"),
                    intVal(ev.get("critical")) + intVal(ev.get("high")),
                    Boolean.TRUE.equals(ev.get("passed")) ? "passed" : "failed"));
        }

        Map<String, Object> art21Out = new LinkedHashMap<>();
        Nis2Art21MeasuresService art21Svc = art21Provider.getIfAvailable();
        if (art21Svc != null) {
            try {
                Map<String, Object> art21 = art21Svc.evaluate(
                        Map.of("dryRun", true, "forceSeed", true), tenantId, actor);
                art21Out.put("present", art21.getOrDefault("present", 0));
                art21Out.put("wave", art21.get("wave"));
                art21Out.put("passed", art21.get("passed"));
            } catch (Exception ignored) {
                art21Out.put("present", 0);
            }
        } else {
            art21Out.put("present", 0);
        }

        if (!dryRun) {
            auditService.record("RUNTIME_EVIDENCE_BOARD", actor, "RuntimeEvidenceBoard", "board",
                    "sensors=" + sensors.size() + " failed=" + totalFailed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sensorCount", sensors.size());
        out.put("totalFailed", totalFailed);
        out.put("sensors", sensors);
        out.put("art21", art21Out);
        out.put("euArticleTags", List.of("NIS2-Art21"));
        out.put("wave", 403);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> evidenceFromBoard(Map<String, Object> body, UUID tenantId, String actor) {
        Map<String, Object> board = board(body == null ? Map.of("dryRun", true) : body, tenantId, actor);
        List<Map<String, Object>> evidence = new ArrayList<>();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> sensors = board.get("sensors") instanceof List<?> l
                ? (List<Map<String, Object>>) l : List.of();
        for (Map<String, Object> s : sensors) {
            if (intVal(s.get("failed")) <= 0) continue;
            Map<String, Object> e = new LinkedHashMap<>();
            e.put("sensor", s.get("sensor"));
            e.put("failed", s.get("failed"));
            e.put("measureHint", "NIS2 Art.21 — detect/respond via " + s.get("sensor"));
            e.put("article", "NIS2 Art.21");
            evidence.add(e);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("evidence", evidence);
        out.put("count", evidence.size());
        out.put("board", board);
        out.put("wave", 403);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> sensor(String name, Object wave, int failed, Object mode) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("sensor", name);
        m.put("wave", wave);
        m.put("failed", failed);
        m.put("mode", mode);
        return m;
    }

    private static int intVal(Object o) {
        return o instanceof Number n ? n.intValue() : 0;
    }
}
