package com.vulnscan.engine.scanner;

import com.vulnscan.core.spi.ScanRequest;

import java.util.UUID;

/** Parse {@code _tenantId} stamped by ScanService into scan options. */
final class ScanTenant {

    private ScanTenant() {}

    static UUID from(ScanRequest request) {
        if (request == null) return null;
        String raw = request.option("_tenantId", "");
        if (raw == null || raw.isBlank()) return null;
        try {
            return UUID.fromString(raw.trim());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
