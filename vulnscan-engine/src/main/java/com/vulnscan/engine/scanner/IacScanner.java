package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.builtin.BuiltinIacEngine;
import com.vulnscan.engine.config.VulnScanProperties;
import com.vulnscan.engine.external.CheckovRunner;
import com.vulnscan.engine.external.ProcessRunner;
import com.vulnscan.engine.external.TrivyJsonParser;
import com.vulnscan.engine.policy.IacRulesetService;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

@Component
public class IacScanner implements VulnerabilityScanner {

    private final BuiltinIacEngine iac;
    private final CheckovRunner checkovRunner;
    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;
    private final TrivyJsonParser trivyJsonParser;
    private final IacRulesetService iacRulesetService;

    public IacScanner(BuiltinIacEngine iac,
                      CheckovRunner checkovRunner,
                      ProcessRunner processRunner,
                      VulnScanProperties properties,
                      TrivyJsonParser trivyJsonParser,
                      IacRulesetService iacRulesetService) {
        this.iac = iac;
        this.checkovRunner = checkovRunner;
        this.processRunner = processRunner;
        this.properties = properties;
        this.trivyJsonParser = trivyJsonParser;
        this.iacRulesetService = iacRulesetService;
    }

    @Override
    public ScanTargetType supports() {
        return ScanTargetType.IAC;
    }

    @Override
    public String name() {
        if (checkovRunner.available()) return "checkov";
        if (processRunner.commandExists(properties.getTools().getTrivyPath())) return "trivy-config";
        return "builtin-iac";
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public ScanResult scan(ScanRequest request) {
        Path root = Path.of(request.target());
        List<FindingDraft> findings = new ArrayList<>();
        String engine = "builtin-iac@0.1";

        // Wave 71 — options.frameworks / checks / applicationId → Checkov/Trivy args
        Map<String, Object> resolved = iacRulesetService.resolveForScan(request.options());
        @SuppressWarnings("unchecked")
        List<String> checkovArgs = (List<String>) resolved.getOrDefault("checkovArgs", List.of());
        @SuppressWarnings("unchecked")
        List<String> trivyArgs = (List<String>) resolved.getOrDefault("trivyArgs", List.of());
        String preferred = resolved.get("engine") == null
                ? "BOTH" : String.valueOf(resolved.get("engine")).toUpperCase(Locale.ROOT);
        boolean runCheckov = !"TRIVY".equals(preferred);
        boolean runTrivy = !"CHECKOV".equals(preferred);

        if (runCheckov && Files.isDirectory(root) && checkovRunner.available()) {
            List<FindingDraft> ck = checkovRunner.scan(root, checkovArgs == null ? List.of() : checkovArgs);
            if (!ck.isEmpty()) {
                findings.addAll(ck);
                engine = "checkov";
            }
        }

        if (findings.isEmpty() && runTrivy && Files.isDirectory(root)
                && processRunner.commandExists(properties.getTools().getTrivyPath())) {
            String trivy = properties.getTools().getTrivyPath();
            List<String> cmd = new ArrayList<>();
            cmd.add(trivy);
            cmd.add("config");
            cmd.add("--quiet");
            cmd.add("--format");
            cmd.add("json");
            if (trivyArgs != null) {
                for (String a : trivyArgs) {
                    if (a != null && !a.isBlank()) cmd.add(a);
                }
            }
            cmd.add(root.toAbsolutePath().toString());
            ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 240);
            List<FindingDraft> parsed = trivyJsonParser.parseImageOrFsReport(out.stdout(), "trivy-config");
            if (!parsed.isEmpty()) {
                findings.addAll(parsed);
                engine = "trivy-config";
            }
        }

        // Always merge builtin policy pack (no fake CVEs)
        findings.addAll(iac.scanPath(root));
        if ("builtin-iac@0.1".equals(engine) && findings.stream().anyMatch(f ->
                f.getEngineUsed() != null && f.getEngineUsed().startsWith("builtin"))) {
            engine = "builtin-iac@0.1";
        } else if (!"builtin-iac@0.1".equals(engine)) {
            engine = engine + "+builtin-iac@0.1";
        }
        return ScanResult.of(findings, engine);
    }
}
