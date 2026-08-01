package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.builtin.BuiltinContainerEngine;
import com.vulnscan.engine.config.VulnScanProperties;
import com.vulnscan.engine.external.GrypeRunner;
import com.vulnscan.engine.external.ProcessRunner;
import com.vulnscan.engine.external.TrivyJsonParser;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

@Component
public class ContainerScanner implements VulnerabilityScanner {

    private final BuiltinContainerEngine builtin;
    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;
    private final TrivyJsonParser trivyJsonParser;
    private final GrypeRunner grypeRunner;

    public ContainerScanner(BuiltinContainerEngine builtin,
                            ProcessRunner processRunner,
                            VulnScanProperties properties,
                            TrivyJsonParser trivyJsonParser,
                            GrypeRunner grypeRunner) {
        this.builtin = builtin;
        this.processRunner = processRunner;
        this.properties = properties;
        this.trivyJsonParser = trivyJsonParser;
        this.grypeRunner = grypeRunner;
    }

    @Override
    public ScanTargetType supports() {
        return ScanTargetType.CONTAINER;
    }

    @Override
    public String name() {
        if (processRunner.commandExists(properties.getTools().getTrivyPath())) return "trivy";
        if (grypeRunner.available()) return "grype";
        return "builtin-container";
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public ScanResult scan(ScanRequest request) {
        String trivy = properties.getTools().getTrivyPath();
        List<FindingDraft> findings = new ArrayList<>();

        if (processRunner.commandExists(trivy)) {
            List<String> cmd = buildTrivyCommand(trivy, request.target());
            ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 300);
            // Trivy returns non-zero when vulns found — still parse stdout
            List<FindingDraft> parsed = trivyJsonParser.parseImageOrFsReport(out.stdout(), "trivy");
            if (!parsed.isEmpty()) {
                findings.addAll(parsed);
                // Still add reference policy from builtin (digest pin etc.) without fake CVEs
                findings.addAll(builtin.scanImage(request.target()).stream()
                        .filter(f -> f.getCategory() != com.vulnscan.core.domain.FindingCategory.CVE)
                        .filter(f -> f.getCategory() != com.vulnscan.core.domain.FindingCategory.INFO
                                || f.getTitle().contains("not digest-pinned")
                                || f.getTitle().contains("runs as root")
                                || f.getTitle().contains("Secret-like")
                                || f.getTitle().contains("Sensitive file"))
                        .toList());
                return ScanResult.of(findings, "trivy");
            }
            if (out.timedOut()) {
                throw new IllegalStateException("Trivy timed out scanning " + request.target());
            }
            // Fall through to Grype / builtin if Trivy produced no parseable JSON
        }

        if (grypeRunner.available()) {
            List<FindingDraft> grype = grypeRunner.scan(request.target());
            if (!grype.isEmpty()) {
                findings.addAll(grype);
                findings.addAll(builtin.scanImage(request.target()).stream()
                        .filter(f -> f.getCategory() != com.vulnscan.core.domain.FindingCategory.CVE)
                        .toList());
                return ScanResult.of(findings, "grype");
            }
        }

        findings.addAll(builtin.scanImage(request.target()));
        return ScanResult.of(findings, "builtin-container@0.1");
    }

    private List<String> buildTrivyCommand(String trivy, String target) {
        Path path = Path.of(target);
        if (Files.exists(path) && Files.isRegularFile(path) && target.endsWith(".tar")) {
            return List.of(trivy, "image", "--quiet", "--format", "json", "--input", target);
        }
        if (Files.exists(path) && Files.isDirectory(path)) {
            return List.of(trivy, "fs", "--quiet", "--format", "json", target);
        }
        return List.of(trivy, "image", "--quiet", "--format", "json", target);
    }
}
