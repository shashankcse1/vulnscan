package com.vulnscan.engine.cspm;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.Nis2Art21MeasuresService;
import com.vulnscan.engine.external.KubescapeEvaluateService;
import com.vulnscan.engine.external.ProwlerEvaluateService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 388 — Unified CSPM evidence board → NIS2 Art.21.
 * Aggregates Prowler/Kubescape/Scout/OpenSCAP/admission cues — not Wiz CSPM board SaaS.
 */
@Service
public class CspmEvidenceBoardService {

    public static final String CUE =
            "CSPM evidence board lite — multi-sensor Art.21 cues; not Wiz CSPM board SaaS / not ENISA";

    private final ObjectProvider<ProwlerEvaluateService> prowlerProvider;
    private final ObjectProvider<KubescapeEvaluateService> kubescapeProvider;
    private final ObjectProvider<ScoutSuiteEvaluateService> scoutProvider;
    private final ObjectProvider<OpenScapIngestService> openscapProvider;
    private final ObjectProvider<AdmissionReportCollectorService> admissionProvider;
    private final ObjectProvider<Nis2Art21MeasuresService> art21Provider;
    private final AuditService auditService;

    public CspmEvidenceBoardService(ObjectProvider<ProwlerEvaluateService> prowlerProvider,
                                    ObjectProvider<KubescapeEvaluateService> kubescapeProvider,
                                    ObjectProvider<ScoutSuiteEvaluateService> scoutProvider,
                                    ObjectProvider<OpenScapIngestService> openscapProvider,
                                    ObjectProvider<AdmissionReportCollectorService> admissionProvider,
                                    ObjectProvider<Nis2Art21MeasuresService> art21Provider,
                                    AuditService auditService) {
        this.prowlerProvider = prowlerProvider;
        this.kubescapeProvider = kubescapeProvider;
        this.scoutProvider = scoutProvider;
        this.openscapProvider = openscapProvider;
        this.admissionProvider = admissionProvider;
        this.art21Provider = art21Provider;
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> sensors = new ArrayList<>();
        int totalFailed = 0;

        ProwlerEvaluateService prowler = prowlerProvider.getIfAvailable();
        if (prowler != null) {
            Map<String, Object> ev = prowler.evaluate(
                    Map.of("dryRun", true, "forceSeed", true, "mode", "CATALOG"), tenantId, actor);
            int failed = intVal(ev.get("failed"));
            totalFailed += failed;
            sensors.add(sensor("prowler", ev.get("wave"), failed, ev.get("mode")));
        }

        KubescapeEvaluateService kube = kubescapeProvider.getIfAvailable();
        if (kube != null) {
            Map<String, Object> ev = kube.evaluate(
                    Map.of("dryRun", true, "forceSeed", true, "mode", "CATALOG"), tenantId, actor);
            int failed = intVal(ev.get("failed"));
            totalFailed += failed;
            sensors.add(sensor("kubescape", ev.get("wave"), failed, ev.get("mode")));
        }

        ScoutSuiteEvaluateService scout = scoutProvider.getIfAvailable();
        if (scout != null) {
            Map<String, Object> ev = scout.evaluate(Map.of("dryRun", true, "forceSeed", true), tenantId, actor);
            int failed = intVal(ev.get("failed"));
            totalFailed += failed;
            sensors.add(sensor("scoutsuite", ev.get("wave"), failed, "catalog-eval"));
        }

        OpenScapIngestService oscap = openscapProvider.getIfAvailable();
        if (oscap != null) {
            Map<String, Object> sum = oscap.summary(tenantId);
            int failed = intVal(sum.get("failed"));
            totalFailed += failed;
            sensors.add(sensor("openscap", sum.get("wave"), failed, "ingest"));
        }

        AdmissionReportCollectorService adm = admissionProvider.getIfAvailable();
        if (adm != null) {
            Map<String, Object> sum = adm.summary(tenantId);
            int failed = intVal(sum.get("denies"));
            totalFailed += failed;
            sensors.add(sensor("admission", sum.get("wave"), failed, "REPORT_ONLY"));
        }

        Map<String, Object> art21 = Map.of();
        Nis2Art21MeasuresService art21Svc = art21Provider.getIfAvailable();
        if (art21Svc != null) {
            try {
                art21 = art21Svc.evaluate(Map.of("dryRun", true, "forceSeed", true), tenantId, actor);
            } catch (Exception ignored) {
            }
        }

        if (!dryRun) {
            auditService.record("CSPM_EVIDENCE_BOARD", actor, "CspmEvidenceBoard", "board",
                    "sensors=" + sensors.size() + " failed=" + totalFailed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sensorCount", sensors.size());
        out.put("totalFailed", totalFailed);
        out.put("sensors", sensors);
        Map<String, Object> art21Out = new LinkedHashMap<>();
        Object present = art21.get("present") != null ? art21.get("present") : art21.get("measureCount");
        art21Out.put("present", present != null ? present : 0);
        art21Out.put("wave", art21.get("wave"));
        art21Out.put("passed", art21.get("passed"));
        out.put("art21", art21Out);
        out.put("euArticleTags", List.of("NIS2-Art21"));
        out.put("wave", 388);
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
            e.put("measureHint", "NIS2 Art.21 — harden " + s.get("sensor") + " controls");
            e.put("article", "NIS2 Art.21");
            evidence.add(e);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("evidence", evidence);
        out.put("count", evidence.size());
        out.put("board", board);
        out.put("wave", 388);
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
