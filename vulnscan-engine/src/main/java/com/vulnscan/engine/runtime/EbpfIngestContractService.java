package com.vulnscan.engine.runtime;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Wave 397 — eBPF ingest contract lite (Tetragon/Tracee).
 * Normalizes event envelopes — not Tetragon/Tracee SaaS / not Falco daemon product.
 */
@Service
public class EbpfIngestContractService {

    public static final String CUE =
            "eBPF ingest contract lite — Tetragon/Tracee event normalize; not Tetragon SaaS / not Falco daemon";

    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> events = new ConcurrentHashMap<>();

    public EbpfIngestContractService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> ingest(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        String engine = body != null && body.get("engine") != null
                ? String.valueOf(body.get("engine")).trim().toUpperCase(Locale.ROOT) : "TETRAGON";

        List<Map<String, Object>> accepted = new ArrayList<>();
        if (body != null && body.get("events") instanceof List<?> list) {
            for (Object o : list) {
                if (!(o instanceof Map<?, ?> m)) continue;
                accepted.add(normalize(m, engine));
            }
        }
        if (forceSeed && accepted.isEmpty()) {
            accepted.addAll(seed(engine));
        }
        if (!dryRun) {
            for (Map<String, Object> e : accepted) events.put(String.valueOf(e.get("id")), e);
            auditService.record("EBPF_INGEST", actor, "EbpfIngest", engine,
                    "events=" + accepted.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("engine", engine);
        out.put("accepted", accepted.size());
        out.put("events", dryRun ? accepted : new ArrayList<>(events.values()).stream().limit(50).toList());
        out.put("wave", 397);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> summary(UUID tenantId) {
        if (events.isEmpty()) {
            for (Map<String, Object> e : seed("TETRAGON")) events.putIfAbsent(String.valueOf(e.get("id")), e);
        }
        Map<String, Long> byEngine = new LinkedHashMap<>();
        for (Map<String, Object> e : events.values()) {
            String eng = String.valueOf(e.getOrDefault("engine", "UNKNOWN"));
            byEngine.merge(eng, 1L, Long::sum);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", events.size());
        out.put("byEngine", byEngine);
        out.put("items", new ArrayList<>(events.values()).stream().limit(30).toList());
        out.put("wave", 397);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> normalize(Map<?, ?> m, String engine) {
        Map<String, Object> e = new LinkedHashMap<>();
        Object id = m.get("id");
        e.put("id", id != null ? id : "ebpf-" + Math.abs(m.hashCode()));
        e.put("engine", m.get("engine") != null ? String.valueOf(m.get("engine")).toUpperCase(Locale.ROOT) : engine);
        e.put("process", m.get("process") != null ? m.get("process") : m.get("binary"));
        e.put("pod", m.get("pod"));
        e.put("namespace", m.get("namespace"));
        e.put("severity", m.get("severity") != null ? m.get("severity") : "MEDIUM");
        e.put("mitre", m.get("mitre"));
        e.put("ingestedAt", Instant.now().toString());
        return e;
    }

    private static List<Map<String, Object>> seed(String engine) {
        List<Map<String, Object>> list = new ArrayList<>();
        list.add(ev("ebpf-1", engine, "/bin/bash", "api", "prod", "HIGH", "T1059"));
        list.add(ev("ebpf-2", "TRACEE", "curl", "worker", "prod", "MEDIUM", "T1105"));
        list.add(ev("ebpf-3", engine, "kubectl", "ops", "kube-system", "CRITICAL", "T1610"));
        return list;
    }

    private static Map<String, Object> ev(String id, String engine, String process, String pod,
                                         String ns, String sev, String mitre) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("engine", engine);
        m.put("process", process);
        m.put("pod", pod);
        m.put("namespace", ns);
        m.put("severity", sev);
        m.put("mitre", mitre);
        m.put("ingestedAt", Instant.now().toString());
        return m;
    }
}
