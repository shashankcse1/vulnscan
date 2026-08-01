package com.vulnscan.engine.edr;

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
 * Optional continuous EDR sync when {@code vulnscan.continuous.edr} / {@code VULNSCAN_CONTINUOUS_EDR}
 * is set (e.g. {@code auto}, {@code crowdstrike}, {@code defender}). Actions remain gated / prod-off.
 */
@Service
public class ContinuousEdrService {

    private static final Logger log = LoggerFactory.getLogger(ContinuousEdrService.class);

    private final EdrDeepConsoleService edrDeepConsoleService;
    private final AuditService auditService;
    private final AtomicBoolean armed = new AtomicBoolean(false);
    private volatile String provider = "auto";

    @Value("${vulnscan.continuous.edr:}")
    private String continuousEdrProperty = "";

    public ContinuousEdrService(EdrDeepConsoleService edrDeepConsoleService, AuditService auditService) {
        this.edrDeepConsoleService = edrDeepConsoleService;
        this.auditService = auditService;
    }

    @PostConstruct
    public void bootstrap() {
        String v = firstNonBlank(continuousEdrProperty,
                System.getenv().getOrDefault("VULNSCAN_CONTINUOUS_EDR", ""));
        if (v.isBlank() || "false".equalsIgnoreCase(v) || "0".equals(v)) {
            return;
        }
        provider = v.trim();
        armed.set(true);
        log.info("Continuous EDR armed (provider={}, interval=vulnscan.continuous.edr-ms)", provider);
    }

    /** Default 6h; override with {@code vulnscan.continuous.edr-ms}. */
    @Scheduled(fixedDelayString = "${vulnscan.continuous.edr-ms:21600000}")
    public void tick() {
        if (!armed.get()) return;
        try {
            Map<String, Object> result = edrDeepConsoleService.syncDeep(provider);
            auditService.record("EDR_CONTINUOUS_SYNC", "system", "Edr", provider,
                    String.valueOf(result.getOrDefault("summary", result.keySet())));
            log.info("Continuous EDR sync completed for provider {}", provider);
        } catch (Exception e) {
            log.warn("Continuous EDR sync failed: {}", e.getMessage());
            auditService.record("EDR_CONTINUOUS_SYNC_FAILED", "system", "Edr", provider, e.getMessage());
        }
    }

    public boolean isArmed() {
        return armed.get();
    }

    /** Test helper. */
    void armForTests(String providerName) {
        this.provider = providerName == null || providerName.isBlank() ? "auto" : providerName;
        this.armed.set(true);
    }

    private static String firstNonBlank(String a, String b) {
        if (a != null && !a.isBlank()) return a.trim();
        if (b != null && !b.isBlank()) return b.trim();
        return "";
    }
}
