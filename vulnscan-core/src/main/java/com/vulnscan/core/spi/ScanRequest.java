package com.vulnscan.core.spi;

import java.util.Collections;
import java.util.Map;
import java.util.UUID;

public record ScanRequest(
        UUID scanId,
        String target,
        Map<String, String> options
) {
    public ScanRequest {
        options = options == null ? Map.of() : Collections.unmodifiableMap(options);
    }

    public String option(String key, String defaultValue) {
        return options.getOrDefault(key, defaultValue);
    }

    public boolean flag(String key, boolean defaultValue) {
        String value = options.get(key);
        if (value == null) {
            return defaultValue;
        }
        return Boolean.parseBoolean(value);
    }
}
