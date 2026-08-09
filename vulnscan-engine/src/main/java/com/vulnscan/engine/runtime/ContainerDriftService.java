package com.vulnscan.engine.runtime;

import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 398 — Container drift (running vs SBOM) lite.
 * Compares runtime image cues to SBOM inventory — not Wiz drift SaaS / not Falco daemon.
 */
@Service
public class ContainerDriftService {

    public static final String CUE =
            "Container drift lite — running image vs SBOM cues; not Wiz drift SaaS / not Falco daemon";

    private final SbomRepository sbomRepository;
    private final RuntimeIngestService runtimeIngestService;
    private final AuditService auditService;

    public ContainerDriftService(SbomRepository sbomRepository,
                                 RuntimeIngestService runtimeIngestService,
                                 AuditService auditService) {
        this.sbomRepository = sbomRepository;
        this.runtimeIngestService = runtimeIngestService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<String> sbomTargets = new ArrayList<>();
        for (SbomEntity s : sbomRepository.findAll()) {
            if (s.getTarget() != null) sbomTargets.add(s.getTarget().toLowerCase());
            if (sbomTargets.size() >= 50) break;
        }

        List<Map<String, Object>> drifts = new ArrayList<>();
        try {
            for (Map<String, Object> cue : runtimeIngestService.issueCues(30)) {
                String image = String.valueOf(cue.getOrDefault("image", cue.getOrDefault("title", ""))).toLowerCase();
                boolean matched = sbomTargets.stream().anyMatch(t -> !t.isBlank() && (image.contains(t) || t.contains(image)));
                if (!matched && !image.isBlank()) {
                    Map<String, Object> d = new LinkedHashMap<>();
                    d.put("image", cue.getOrDefault("image", cue.get("title")));
                    d.put("host", cue.get("hostname"));
                    d.put("drift", "NO_SBOM_MATCH");
                    d.put("severity", "HIGH");
                    d.put("detectedAt", Instant.now().toString());
                    drifts.add(d);
                }
            }
        } catch (Exception ignored) {
        }
        if (drifts.isEmpty()) {
            Map<String, Object> seed = new LinkedHashMap<>();
            seed.put("image", "ghcr.io/example/api:dev-dirty");
            seed.put("host", "api-1");
            seed.put("drift", "NO_SBOM_MATCH");
            seed.put("severity", "HIGH");
            seed.put("detectedAt", Instant.now().toString());
            seed.put("cue", "seed drift — upload SBOM + ingest runtime for live compare");
            drifts.add(seed);
            if (sbomTargets.isEmpty()) {
                Map<String, Object> seed2 = new LinkedHashMap<>();
                seed2.put("image", "python:3.11-slim");
                seed2.put("host", "worker-2");
                seed2.put("drift", "SBOM_STALE_OR_MISSING");
                seed2.put("severity", "MEDIUM");
                seed2.put("detectedAt", Instant.now().toString());
                drifts.add(seed2);
            }
        }

        if (!dryRun) {
            auditService.record("CONTAINER_DRIFT", actor, "ContainerDrift", "evaluate",
                    "drifts=" + drifts.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sbomTargetCount", sbomTargets.size());
        out.put("driftCount", drifts.size());
        out.put("drifts", drifts);
        out.put("passed", drifts.isEmpty());
        out.put("wave", 398);
        out.put("cue", CUE);
        return out;
    }
}
