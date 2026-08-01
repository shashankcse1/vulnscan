package com.vulnscan.core.spi;

import java.util.List;

public record ScanResult(
        List<FindingDraft> findings,
        String engineVersion,
        String rawReportPath
) {
    public static ScanResult of(List<FindingDraft> findings, String engineVersion) {
        return new ScanResult(findings, engineVersion, null);
    }
}
