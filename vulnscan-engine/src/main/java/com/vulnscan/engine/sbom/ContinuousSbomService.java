package com.vulnscan.engine.sbom;

import com.vulnscan.engine.audit.AuditService;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Optional continuous SBOM re-eval when {@code vulnscan.continuous.sbom} /
 * {@code VULNSCAN_CONTINUOUS_SBOM} is true — rematch stored CycloneDX to OSV without recloning.
 */
@Service
public class ContinuousSbomService {

    private static final Logger log = LoggerFactory.getLogger(ContinuousSbomService.class);

    private final SbomReevalService sbomReevalService;
    private final AuditService auditService;
    private final AtomicBoolean armed = new AtomicBoolean(false);

    @Value("${vulnscan.continuous.sbom:}")
    private String continuousSbomProperty = "";

    public ContinuousSbomService(SbomReevalService sbomReevalService, AuditService auditService) {
        this.sbomReevalService = sbomReevalService;
        this.auditService = auditService;
    }

    @PostConstruct
    public void bootstrap() {
        String v = firstNonBlank(continuousSbomProperty,
                System.getenv().getOrDefault("VULNSCAN_CONTINUOUS_SBOM", ""));
        if (v.isBlank() || "false".equalsIgnoreCase(v) || "0".equals(v)) {
            return;
        }
        armed.set(true);
        log.info("Continuous SBOM re-eval armed (interval=vulnscan.continuous.sbom-ms)");
    }

    /** Default 12h; override with {@code vulnscan.continuous.sbom-ms}. */
    @Scheduled(fixedDelayString = "${vulnscan.continuous.sbom-ms:43200000}")
    public void tick() {
        if (!armed.get()) return;
        try {
            Map<String, Object> result = sbomReevalService.reevaluateAll(25);
            auditService.record("SBOM_CONTINUOUS_REEVAL", "system", "Sbom", "batch",
                    String.valueOf(result));
            log.info("Continuous SBOM re-eval completed: {}", result);
        } catch (Exception e) {
            log.warn("Continuous SBOM re-eval failed: {}", e.getMessage());
            auditService.record("SBOM_CONTINUOUS_REEVAL_FAILED", "system", "Sbom", "batch", e.getMessage());
        }
    }

    public boolean isArmed() {
        return armed.get();
    }

    private static String firstNonBlank(String a, String b) {
        if (a != null && !a.isBlank()) return a;
        return b == null ? "" : b;
    }
}
