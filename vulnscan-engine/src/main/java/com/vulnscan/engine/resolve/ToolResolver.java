package com.vulnscan.engine.resolve;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.config.VulnScanProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;

@Component
public class ToolResolver {

    private static final Logger log = LoggerFactory.getLogger(ToolResolver.class);

    private final VulnScanProperties properties;
    private final Map<ScanTargetType, List<VulnerabilityScanner>> scannersByType = new EnumMap<>(ScanTargetType.class);

    public ToolResolver(VulnScanProperties properties, List<VulnerabilityScanner> scanners) {
        this.properties = properties;
        for (VulnerabilityScanner scanner : scanners) {
            scannersByType.computeIfAbsent(scanner.supports(), t -> new java.util.ArrayList<>()).add(scanner);
        }
    }

    public ScanResult resolveAndScan(ScanTargetType type, ScanRequest request) {
        List<VulnerabilityScanner> candidates = scannersByType.getOrDefault(type, List.of());
        if (candidates.isEmpty()) {
            throw new IllegalArgumentException("No scanner registered for " + type);
        }

        VulnerabilityScanner external = null;
        VulnerabilityScanner builtin = null;
        for (VulnerabilityScanner scanner : candidates) {
            if (scanner.name().startsWith("builtin-")) {
                builtin = scanner;
            } else if (scanner.isAvailable()) {
                external = scanner;
            }
        }

        if (properties.isPreferExternal() && external != null) {
            log.info("Using external scanner {} for {}", external.name(), type);
            return external.scan(request);
        }
        if (properties.isAllowBuiltinFallback() && builtin != null) {
            log.info("Using builtin scanner {} for {}", builtin.name(), type);
            return builtin.scan(request);
        }
        if (external != null) {
            return external.scan(request);
        }
        throw new IllegalStateException("No available scanner for " + type
                + " (external missing and builtin fallback disabled)");
    }

    public List<ScannerInfo> listScanners() {
        return scannersByType.values().stream()
                .flatMap(List::stream)
                .map(s -> new ScannerInfo(s.name(), s.supports(), s.isAvailable(), s.name().startsWith("builtin-")))
                .toList();
    }

    public record ScannerInfo(String name, ScanTargetType type, boolean available, boolean builtin) {
    }
}
