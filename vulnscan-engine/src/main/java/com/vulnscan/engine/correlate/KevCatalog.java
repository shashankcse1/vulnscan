package com.vulnscan.engine.correlate;

import java.util.Set;

/** Embedded CISA KEV subset for air-gapped prioritization. */
public final class KevCatalog {
    private static final Set<String> KEV = Set.of(
            "CVE-2021-44228",
            "CVE-2022-22965",
            "CVE-2023-34362",
            "CVE-2024-1709",
            "CVE-2023-4966",
            "CVE-2024-3400",
            "CVE-2023-20198",
            "CVE-2022-41040",
            "CVE-2021-34527",
            "CVE-2020-1472"
    );

    private KevCatalog() {}

    public static Set<String> embedded() {
        return KEV;
    }

    /** Prefer {@link ThreatIntelService#isKev(String)} when a Spring bean is available. */
    public static boolean isKev(String cveId) {
        return cveId != null && KEV.contains(cveId.trim().toUpperCase());
    }
}
