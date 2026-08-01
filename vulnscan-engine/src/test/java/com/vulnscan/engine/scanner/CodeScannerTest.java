package com.vulnscan.engine.scanner;

import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.engine.builtin.BuiltinSastEngine;
import com.vulnscan.engine.builtin.BuiltinScaEngine;
import com.vulnscan.engine.builtin.BuiltinSecretsEngine;
import com.vulnscan.engine.config.VulnScanProperties;
import com.vulnscan.engine.external.CodeQlRunner;
import com.vulnscan.engine.external.OsvScannerRunner;
import com.vulnscan.engine.external.ProcessRunner;
import com.vulnscan.engine.external.SemgrepRunner;
import com.vulnscan.engine.external.SpotBugsRunner;
import com.vulnscan.engine.external.TrivyFsRunner;
import com.vulnscan.engine.osv.OsvClient;
import com.vulnscan.engine.policy.QualityProfileFilter;
import com.vulnscan.engine.policy.QualityProfileService;
import com.vulnscan.engine.policy.RulePackService;
import com.vulnscan.engine.policy.SemgrepRulesetService;
import com.vulnscan.engine.reachability.ReachabilityAnalyzer;
import com.vulnscan.engine.sbom.CycloneDxGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * {@code CodeScanner} enricher-availability honesty: when an operator opts into an enricher
 * (via {@code options.enrichers}) whose CLI tool isn't on PATH, the scan should surface an
 * INFO finding explaining that instead of silently doing nothing.
 */
class CodeScannerTest {

    private CodeScanner scanner(ProcessRunner processRunner, VulnScanProperties properties) {
        SemgrepRulesetService rulesets = mock(SemgrepRulesetService.class);
        when(rulesets.resolveConfigsForScan(any())).thenReturn(List.of("auto"));
        QualityProfileService profiles = mock(QualityProfileService.class);
        when(profiles.filterForScan(any())).thenReturn(QualityProfileFilter.disabled());
        return new CodeScanner(
                new BuiltinScaEngine(),
                new BuiltinSastEngine(mock(RulePackService.class)),
                new BuiltinSecretsEngine(mock(RulePackService.class)),
                new OsvClient(properties),
                new CycloneDxGenerator(),
                properties,
                new SemgrepRunner(processRunner, properties),
                rulesets,
                profiles,
                new OsvScannerRunner(processRunner, properties),
                new ReachabilityAnalyzer(),
                new SpotBugsRunner(processRunner, properties),
                new TrivyFsRunner(processRunner, properties),
                new CodeQlRunner(processRunner, properties));
    }

    @Test
    void surfacesInfoFindingWhenConfiguredEnricherToolIsMissing(@TempDir Path dir) throws Exception {
        Files.writeString(dir.resolve("App.java"), "class App { void x() {} }\n");

        ProcessRunner processRunner = mock(ProcessRunner.class);
        when(processRunner.commandExists(any())).thenReturn(false); // no tool on PATH — spotbugs included
        VulnScanProperties properties = new VulnScanProperties();
        properties.setAirGap(true); // skip network-dependent OSV/Trivy/osv-scanner branches

        CodeScanner scanner = scanner(processRunner, properties);
        ScanRequest request = new ScanRequest(UUID.randomUUID(), dir.toString(),
                Map.of("enrichers", "spotbugs"));

        ScanResult result = scanner.scan(request);
        List<FindingDraft> findings = result.findings();

        FindingDraft hint = findings.stream()
                .filter(f -> "enrichers-hint".equals(f.getRawTool()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("expected an enrichers-hint INFO finding"));
        assertTrue(hint.getTitle().toLowerCase().contains("spotbugs"));
        assertTrue(hint.getDescription().toLowerCase().contains("not available")
                || hint.getDescription().toLowerCase().contains("not found")
                || hint.getDescription().toLowerCase().contains("no spotbugs"));
        assertTrue(hint.getFingerprint().startsWith("enrichers-hint|spotbugs|"));
    }

    @Test
    void noEnricherHintWhenNoEnrichersAreConfigured(@TempDir Path dir) throws Exception {
        Files.writeString(dir.resolve("App.java"), "class App { void x() {} }\n");

        ProcessRunner processRunner = mock(ProcessRunner.class);
        when(processRunner.commandExists(any())).thenReturn(false);
        VulnScanProperties properties = new VulnScanProperties();
        properties.setAirGap(true);

        CodeScanner scanner = scanner(processRunner, properties);
        ScanRequest request = new ScanRequest(UUID.randomUUID(), dir.toString(), Map.of());

        ScanResult result = scanner.scan(request);

        assertFalse(result.findings().stream().anyMatch(f -> "enrichers-hint".equals(f.getRawTool())));
    }
}
