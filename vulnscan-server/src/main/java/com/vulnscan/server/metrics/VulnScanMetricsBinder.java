package com.vulnscan.server.metrics;

import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.core.repository.SbomRepository;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.binder.MeterBinder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Wave 32 — Micrometer gauges for Prometheus scrapes (Dependency-Track / ops parity).
 */
@Component
public class VulnScanMetricsBinder implements MeterBinder {

    private static final Logger log = LoggerFactory.getLogger(VulnScanMetricsBinder.class);

    private final ScanJobRepository scanJobRepository;
    private final FindingRepository findingRepository;
    private final SbomRepository sbomRepository;

    public VulnScanMetricsBinder(ScanJobRepository scanJobRepository,
                                 FindingRepository findingRepository,
                                 SbomRepository sbomRepository) {
        this.scanJobRepository = scanJobRepository;
        this.findingRepository = findingRepository;
        this.sbomRepository = sbomRepository;
    }

    @Override
    public void bindTo(MeterRegistry registry) {
        Gauge.builder("vulnscan.scans", this, b -> safe(() -> (double) b.scanJobRepository.count()))
                .description("Total scan jobs")
                .tag("status", "all")
                .register(registry);
        Gauge.builder("vulnscan.scans", this, b -> safe(() ->
                        (double) b.scanJobRepository.findByStatus(ScanStatus.COMPLETED).size()))
                .description("Completed scans")
                .tag("status", "completed")
                .register(registry);
        Gauge.builder("vulnscan.scans", this, b -> safe(() ->
                        (double) b.scanJobRepository.findByStatus(ScanStatus.FAILED).size()))
                .description("Failed scans")
                .tag("status", "failed")
                .register(registry);
        Gauge.builder("vulnscan.scans", this, b -> safe(() ->
                        (double) b.scanJobRepository.findByStatus(ScanStatus.RUNNING).size()))
                .description("Running scans")
                .tag("status", "running")
                .register(registry);
        Gauge.builder("vulnscan.findings", this, b -> safe(() -> (double) b.findingRepository.count()))
                .description("Total findings")
                .tag("severity", "all")
                .register(registry);
        for (Severity s : Severity.values()) {
            Gauge.builder("vulnscan.findings", this, b -> safe(() -> (double) b.findingRepository.countBySeverity(s)))
                    .tag("severity", s.name())
                    .description("Findings by severity")
                    .register(registry);
        }
        Gauge.builder("vulnscan.sboms", this, b -> safe(() -> (double) b.sbomRepository.count()))
                .description("Stored SBOMs")
                .register(registry);
    }

    private double safe(DoubleSupplier supplier) {
        try {
            return supplier.getAsDouble();
        } catch (Exception e) {
            log.debug("metrics sample failed: {}", e.toString());
            return 0d;
        }
    }

    @FunctionalInterface
    private interface DoubleSupplier {
        double getAsDouble();
    }
}
