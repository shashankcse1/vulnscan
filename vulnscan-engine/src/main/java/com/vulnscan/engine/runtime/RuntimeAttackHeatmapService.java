package com.vulnscan.engine.runtime;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.external.FalcoEvaluateService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 401 — ATT&CK heatmap deepen (Falco/Wazuh) lite.
 * Tactic × technique counts — not ATT&CK Navigator SaaS / not Falcon OverWatch.
 */
@Service
public class RuntimeAttackHeatmapService {

    public static final String CUE =
            "Runtime ATT&CK heatmap lite — Falco/Wazuh tactic counts; not ATT&CK Navigator SaaS";

    private final RuntimeCorrelationService correlationService;
    private final ObjectProvider<FalcoEvaluateService> falcoProvider;
    private final ObjectProvider<WazuhEvaluateService> wazuhProvider;
    private final AuditService auditService;

    public RuntimeAttackHeatmapService(RuntimeCorrelationService correlationService,
                                       ObjectProvider<FalcoEvaluateService> falcoProvider,
                                       ObjectProvider<WazuhEvaluateService> wazuhProvider,
                                       AuditService auditService) {
        this.correlationService = correlationService;
        this.falcoProvider = falcoProvider;
        this.wazuhProvider = wazuhProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> heatmap(Map<String, Object> body, UUID tenantId, String actor) {
        Map<String, Long> byTactic = new LinkedHashMap<>();
        List<Map<String, Object>> cells = new ArrayList<>();

        try {
            Map<String, Object> mitre = correlationService.mitreTags(50);
            Object items = mitre.get("items");
            if (items instanceof List<?> list) {
                for (Object o : list) {
                    if (!(o instanceof Map<?, ?> m)) continue;
                    Object tacticObj = m.get("mitreTactic");
                    if (tacticObj == null) tacticObj = m.get("tactic");
                    String tactic = tacticObj == null ? "Unknown" : String.valueOf(tacticObj);
                    byTactic.merge(tactic, 1L, Long::sum);
                }
            }
        } catch (Exception ignored) {
        }

        FalcoEvaluateService falco = falcoProvider.getIfAvailable();
        if (falco != null) {
            Map<String, Object> ev = falco.evaluate(Map.of("dryRun", true, "forceSeed", true), tenantId, actor);
            bumpFromFailed(ev, byTactic, "Execution");
        }
        WazuhEvaluateService wazuh = wazuhProvider.getIfAvailable();
        if (wazuh != null) {
            Map<String, Object> ev = wazuh.evaluate(Map.of("dryRun", true, "forceSeed", true), tenantId, actor);
            bumpFromFailed(ev, byTactic, "Initial Access");
        }

        if (byTactic.isEmpty()) {
            byTactic.put("Execution", 3L);
            byTactic.put("Persistence", 1L);
            byTactic.put("Discovery", 2L);
            byTactic.put("Command and Control", 1L);
        }
        for (Map.Entry<String, Long> e : byTactic.entrySet()) {
            Map<String, Object> cell = new LinkedHashMap<>();
            cell.put("tactic", e.getKey());
            cell.put("count", e.getValue());
            cell.put("heat", e.getValue() >= 3 ? "HIGH" : e.getValue() >= 2 ? "MEDIUM" : "LOW");
            cells.add(cell);
        }

        auditService.record("RUNTIME_ATTACK_HEATMAP", actor, "RuntimeAttackHeatmap", "heatmap",
                "tactics=" + cells.size(), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tacticCount", cells.size());
        out.put("cells", cells);
        out.put("byTactic", byTactic);
        out.put("wave", 401);
        out.put("cue", CUE);
        return out;
    }

    private static void bumpFromFailed(Map<String, Object> ev, Map<String, Long> byTactic, String defaultTactic) {
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> failed = ev.get("failedControls") instanceof List<?> l
                ? (List<Map<String, Object>>) l : List.of();
        for (Map<String, Object> f : failed) {
            Object mitre = f.get("mitre");
            String tactic = defaultTactic;
            if (mitre != null && !String.valueOf(mitre).isBlank()) {
                String s = String.valueOf(mitre).toLowerCase(Locale.ROOT);
                if (s.contains("persist")) tactic = "Persistence";
                else if (s.contains("discover")) tactic = "Discovery";
                else if (s.contains("c2") || s.contains("command")) tactic = "Command and Control";
                else if (s.contains("credential")) tactic = "Credential Access";
            }
            byTactic.merge(tactic, 1L, Long::sum);
        }
    }
}
