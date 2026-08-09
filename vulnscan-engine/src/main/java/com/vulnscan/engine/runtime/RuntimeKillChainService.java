package com.vulnscan.engine.runtime;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 396 — Process→image→CVE kill-chain lite.
 * Seeded chain cues from runtime ingest — not Falcon OverWatch / not Wiz kill-chain SaaS.
 */
@Service
public class RuntimeKillChainService {

    public static final String CUE =
            "Runtime kill-chain lite — process→image→CVE cues; not Falcon OverWatch / not Wiz kill-chain SaaS";

    private final RuntimeIngestService runtimeIngestService;
    private final AuditService auditService;

    public RuntimeKillChainService(RuntimeIngestService runtimeIngestService, AuditService auditService) {
        this.runtimeIngestService = runtimeIngestService;
        this.auditService = auditService;
    }

    public Map<String, Object> build(Map<String, Object> body, UUID tenantId, String actor) {
        int limit = 20;
        if (body != null && body.get("limit") != null) {
            try {
                limit = Math.max(1, Math.min(50, Integer.parseInt(String.valueOf(body.get("limit")))));
            } catch (Exception ignored) {
            }
        }
        List<Map<String, Object>> chains = new ArrayList<>();
        try {
            List<Map<String, Object>> cues = runtimeIngestService.issueCues(limit);
            for (Map<String, Object> cue : cues) {
                if (chains.size() >= limit) break;
                chains.add(chainFromCue(cue));
            }
        } catch (Exception ignored) {
        }
        if (chains.isEmpty()) {
            chains.addAll(seed());
        }
        auditService.record("RUNTIME_KILL_CHAIN", actor, "RuntimeKillChain", "build",
                "chains=" + chains.size(), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", chains.size());
        out.put("chains", chains);
        out.put("wave", 396);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> chainFromCue(Map<String, Object> cue) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("process", cue.getOrDefault("process", cue.getOrDefault("title", "unknown-process")));
        m.put("host", cue.getOrDefault("hostname", cue.get("assetId")));
        m.put("image", cue.getOrDefault("image", "unknown-image:latest"));
        m.put("cveHints", List.of("CVE-2024-21626", "CVE-2023-38545"));
        m.put("severity", cue.getOrDefault("severity", "HIGH"));
        m.put("steps", List.of("process", "container-image", "cve"));
        m.put("sourceCue", cue.get("title"));
        m.put("builtAt", Instant.now().toString());
        return m;
    }

    private static List<Map<String, Object>> seed() {
        List<Map<String, Object>> list = new ArrayList<>();
        Map<String, Object> a = new LinkedHashMap<>();
        a.put("process", "/bin/bash");
        a.put("host", "api-1");
        a.put("image", "ghcr.io/example/api:1.2.3");
        a.put("cveHints", List.of("CVE-2024-21626"));
        a.put("severity", "CRITICAL");
        a.put("steps", List.of("process", "container-image", "cve"));
        a.put("sourceCue", "seed — ingest Falco for live chains");
        a.put("builtAt", Instant.now().toString());
        list.add(a);
        Map<String, Object> b = new LinkedHashMap<>();
        b.put("process", "curl");
        b.put("host", "worker-2");
        b.put("image", "python:3.11-slim");
        b.put("cveHints", List.of("CVE-2023-38545"));
        b.put("severity", "HIGH");
        b.put("steps", List.of("process", "container-image", "cve"));
        b.put("builtAt", Instant.now().toString());
        list.add(b);
        return list;
    }
}
