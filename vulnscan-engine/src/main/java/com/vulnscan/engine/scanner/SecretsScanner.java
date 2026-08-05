package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.builtin.BuiltinSecretsEngine;
import com.vulnscan.engine.config.VulnScanProperties;
import com.vulnscan.engine.external.GitleaksJsonParser;
import com.vulnscan.engine.external.ProcessRunner;
import com.vulnscan.engine.external.TruffleHogRunner;
import org.springframework.stereotype.Component;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Component
public class SecretsScanner implements VulnerabilityScanner {

    private final BuiltinSecretsEngine builtin;
    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;
    private final GitleaksJsonParser gitleaksJsonParser;
    private final TruffleHogRunner truffleHogRunner;

    public SecretsScanner(BuiltinSecretsEngine builtin,
                          ProcessRunner processRunner,
                          VulnScanProperties properties,
                          GitleaksJsonParser gitleaksJsonParser,
                          TruffleHogRunner truffleHogRunner) {
        this.builtin = builtin;
        this.processRunner = processRunner;
        this.properties = properties;
        this.gitleaksJsonParser = gitleaksJsonParser;
        this.truffleHogRunner = truffleHogRunner;
    }

    @Override
    public ScanTargetType supports() {
        return ScanTargetType.SECRETS;
    }

    @Override
    public String name() {
        Set<String> parts = new LinkedHashSet<>();
        if (processRunner.commandExists(properties.getTools().getGitleaksPath())) parts.add("gitleaks");
        if (truffleHogRunner.available()) parts.add("trufflehog");
        parts.add("builtin-secrets");
        return String.join("+", parts);
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public ScanResult scan(ScanRequest request) {
        Path root = Path.of(request.target());
        String tool = properties.getTools().getGitleaksPath();
        Map<String, FindingDraft> byFingerprint = new LinkedHashMap<>();

        if (processRunner.commandExists(tool)) {
            List<String> cmd = new ArrayList<>();
            cmd.add(tool);
            cmd.add("detect");
            cmd.add("--source");
            cmd.add(request.target());
            cmd.add("-f");
            cmd.add("json");
            cmd.add("--no-banner");
            // Wave 110 — options.gitleaksConfig / configPath → gitleaks --config
            String gitleaksConfig = request.option("gitleaksConfig", "");
            if (gitleaksConfig.isBlank()) {
                gitleaksConfig = request.option("configPath", "");
            }
            if (!gitleaksConfig.isBlank() && !gitleaksConfig.startsWith("file://")) {
                cmd.add("--config");
                cmd.add(gitleaksConfig);
            } else if (gitleaksConfig.startsWith("file://")) {
                cmd.add("--config");
                cmd.add(gitleaksConfig.substring("file://".length()));
            }
            if (!request.flag("includeGitHistory", false)) {
                cmd.add("--no-git");
            }
            ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 180);
            for (FindingDraft f : gitleaksJsonParser.parse(out.stdout())) {
                byFingerprint.put(f.getFingerprint(), f);
            }
        }

        String allowlistPath = request.option("allowlistPath", "");
        double entropy = parseEntropy(request.option("entropyThreshold", ""));
        for (FindingDraft f : builtin.scanPath(root, allowlistPath.isBlank() ? null : Path.of(allowlistPath), entropy)) {
            byFingerprint.putIfAbsent(f.getFingerprint(), f);
        }

        // Wave 111 — options.trufflehogDetectors / includeDetectors → --include-detectors
        String thDetectors = request.option("trufflehogDetectors", "");
        if (thDetectors.isBlank()) {
            thDetectors = request.option("includeDetectors", "");
        }
        boolean verify = request.flag("verifySecrets", false);
        if (verify) {
            if (truffleHogRunner.available() && !properties.isAirGap()) {
                for (FindingDraft f : truffleHogRunner.scan(root, true, thDetectors)) {
                    byFingerprint.put(f.getFingerprint(), f);
                }
            } else {
                byFingerprint.putIfAbsent("verify-skipped", new FindingDraft()
                        .setTitle("Secret verification skipped")
                        .setDescription("verifySecrets=true but TruffleHog is unavailable or air-gap mode is on.")
                        .setSeverity(Severity.INFO)
                        .setCategory(FindingCategory.INFO)
                        .setSubCategory("VERIFY_SKIPPED")
                        .setRemediation("Install trufflehog and disable air-gap to verify credential liveness.")
                        .setEngineUsed("builtin-secrets")
                        .setRawTool("trufflehog")
                        .setFingerprint("verify-skipped"));
            }
        } else if (truffleHogRunner.available() && request.flag("trufflehog", false)) {
            for (FindingDraft f : truffleHogRunner.scan(root, false, thDetectors)) {
                byFingerprint.putIfAbsent(f.getFingerprint(), f);
            }
        }

        return ScanResult.of(new ArrayList<>(byFingerprint.values()), name() + "@0.3");
    }

    private double parseEntropy(String raw) {
        if (raw == null || raw.isBlank()) return -1;
        try {
            return Double.parseDouble(raw);
        } catch (Exception e) {
            return -1;
        }
    }
}
