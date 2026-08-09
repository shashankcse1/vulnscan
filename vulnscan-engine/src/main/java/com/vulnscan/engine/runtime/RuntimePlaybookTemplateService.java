package com.vulnscan.engine.runtime;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Wave 405 — CDR playbook templates lite (not SOAR).
 * In-memory runtime response templates — not SOAR engine / not Falcon Fusion.
 */
@Service
public class RuntimePlaybookTemplateService {

    public static final String CUE =
            "Runtime playbook templates lite — CDR response cues; not SOAR engine / not Falcon Fusion";

    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> playbooks = new ConcurrentHashMap<>();

    public RuntimePlaybookTemplateService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> list(UUID tenantId) {
        ensureSeed();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", playbooks.size());
        out.put("playbooks", new ArrayList<>(playbooks.values()));
        out.put("wave", 405);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> reload(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        List<Map<String, Object>> loaded = seed();
        // also surface agent-coverage playbook cue if present
        try {
            ClassPathResource res = new ClassPathResource("playbooks/agent-coverage.yaml");
            if (res.exists()) {
                try (BufferedReader br = new BufferedReader(
                        new InputStreamReader(res.getInputStream(), StandardCharsets.UTF_8))) {
                    String first = br.readLine();
                    Map<String, Object> pb = new LinkedHashMap<>();
                    pb.put("id", "agent-coverage");
                    pb.put("title", "Agent coverage gap response");
                    pb.put("trigger", "AGENT_GAP");
                    pb.put("source", "classpath:playbooks/agent-coverage.yaml");
                    pb.put("cue", first == null ? "agent-coverage" : first.trim());
                    loaded.add(pb);
                }
            }
        } catch (Exception ignored) {
        }
        if (!dryRun) {
            playbooks.clear();
            for (Map<String, Object> p : loaded) playbooks.put(String.valueOf(p.get("id")), p);
            auditService.record("RUNTIME_PLAYBOOK_RELOAD", actor, "RuntimePlaybooks", "reload",
                    "count=" + loaded.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("reloaded", loaded.size());
        out.put("playbooks", dryRun ? loaded : new ArrayList<>(playbooks.values()));
        out.put("wave", 405);
        out.put("cue", CUE);
        return out;
    }

    private void ensureSeed() {
        if (!playbooks.isEmpty()) return;
        for (Map<String, Object> p : seed()) playbooks.putIfAbsent(String.valueOf(p.get("id")), p);
    }

    private static List<Map<String, Object>> seed() {
        List<Map<String, Object>> list = new ArrayList<>();
        list.add(pb("rt-shell-isolate", "Container shell spawn isolate", "FALCO_SHELL",
                List.of("confirm host", "cordon node cue", "capture triage bundle")));
        list.add(pb("rt-port-review", "Unexpected listener review", "OSQUERY_LISTEN",
                List.of("verify service owner", "close port or accept risk", "ticket cue")));
        list.add(pb("rt-bruteforce", "Brute-force response", "WAZUH_AUTH",
                List.of("block source IP cue", "force MFA review", "notify SOC")));
        list.add(pb("rt-drift", "Container drift remediation", "CONTAINER_DRIFT",
                List.of("rebuild from signed image", "regenerate SBOM", "redeploy")));
        return list;
    }

    private static Map<String, Object> pb(String id, String title, String trigger, List<String> steps) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("title", title);
        m.put("trigger", trigger);
        m.put("steps", steps);
        m.put("mode", "TEMPLATE_ONLY");
        m.put("updatedAt", Instant.now().toString());
        return m;
    }
}
