package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.builtin.BuiltinDastEngine;
import com.vulnscan.engine.builtin.BuiltinZeroTrustEngine;
import org.springframework.stereotype.Component;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * API scanner: static Zero Trust/OpenAPI unprotected checks + optional live probe against baseUrl.
 */
@Component
public class ApiScanner implements VulnerabilityScanner {

    private final BuiltinZeroTrustEngine zeroTrustEngine;
    private final BuiltinDastEngine dastEngine;

    public ApiScanner(BuiltinZeroTrustEngine zeroTrustEngine, BuiltinDastEngine dastEngine) {
        this.zeroTrustEngine = zeroTrustEngine;
        this.dastEngine = dastEngine;
    }

    @Override
    public ScanTargetType supports() { return ScanTargetType.API; }

    @Override
    public String name() { return "builtin-api"; }

    @Override
    public boolean isAvailable() { return true; }

    @Override
    public ScanResult scan(ScanRequest request) {
        List<FindingDraft> findings = new ArrayList<>(zeroTrustEngine.analyze(Path.of(request.target())));
        String baseUrl = request.option("baseUrl", "");
        if (!baseUrl.isBlank()) {
            if (!request.flag("ownedTarget", false) && !request.flag("owned", false)) {
                findings.add(new FindingDraft()
                        .setTitle("Live API probe skipped — ownedTarget not attested")
                        .setSeverity(Severity.INFO)
                        .setCategory(FindingCategory.INFO)
                        .setEngineUsed("builtin-api@0.1")
                        .setRawTool("builtin-api"));
            } else {
                findings.addAll(dastEngine.scanUrl(baseUrl.replaceAll("/$", "") + "/"));
                // Probe a few sensitive-looking paths from findings
                findings.stream()
                        .filter(f -> "ZT_UNPROTECTED_API".equals(f.getSubCategory()))
                        .map(FindingDraft::getLocation)
                        .filter(loc -> loc != null && loc.contains("#"))
                        .map(loc -> loc.substring(loc.indexOf('#') + 1).trim())
                        .map(op -> {
                            String[] parts = op.split("\\s+", 2);
                            return parts.length == 2 ? parts[1] : null;
                        })
                        .filter(p -> p != null && p.startsWith("/"))
                        .distinct()
                        .limit(5)
                        .forEach(path -> findings.addAll(dastEngine.scanUrl(baseUrl.replaceAll("/$", "") + path)));
            }
        }
        return ScanResult.of(findings, "builtin-api@0.1");
    }
}
