package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.builtin.BuiltinSastEngine;
import com.vulnscan.engine.builtin.BuiltinScaEngine;
import com.vulnscan.engine.builtin.BuiltinSecretsEngine;
import com.vulnscan.engine.config.VulnScanProperties;
import com.vulnscan.engine.external.CodeQlRunner;
import com.vulnscan.engine.external.OsvScannerRunner;
import com.vulnscan.engine.external.SemgrepRunner;
import com.vulnscan.engine.external.SpotBugsRunner;
import com.vulnscan.engine.external.TrivyFsRunner;
import com.vulnscan.engine.osv.OsvClient;
import com.vulnscan.engine.policy.QualityProfileFilter;
import com.vulnscan.engine.policy.QualityProfileService;
import com.vulnscan.engine.policy.SemgrepRulesetService;
import com.vulnscan.engine.reachability.ReachabilityAnalyzer;
import com.vulnscan.engine.sbom.CycloneDxGenerator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

@Component
public class CodeScanner implements VulnerabilityScanner {

    private static final Logger log = LoggerFactory.getLogger(CodeScanner.class);

    private final BuiltinScaEngine sca;
    private final BuiltinSastEngine sast;
    private final BuiltinSecretsEngine secrets;
    private final OsvClient osvClient;
    private final CycloneDxGenerator cycloneDxGenerator;
    private final VulnScanProperties properties;
    private final SemgrepRunner semgrepRunner;
    private final SemgrepRulesetService semgrepRulesetService;
    private final QualityProfileService qualityProfileService;
    private final OsvScannerRunner osvScannerRunner;
    private final ReachabilityAnalyzer reachabilityAnalyzer;
    private final SpotBugsRunner spotBugsRunner;
    private final TrivyFsRunner trivyFsRunner;
    private final CodeQlRunner codeQlRunner;

    public CodeScanner(BuiltinScaEngine sca,
                       BuiltinSastEngine sast,
                       BuiltinSecretsEngine secrets,
                       OsvClient osvClient,
                       CycloneDxGenerator cycloneDxGenerator,
                       VulnScanProperties properties,
                       SemgrepRunner semgrepRunner,
                       SemgrepRulesetService semgrepRulesetService,
                       QualityProfileService qualityProfileService,
                       OsvScannerRunner osvScannerRunner,
                       ReachabilityAnalyzer reachabilityAnalyzer,
                       SpotBugsRunner spotBugsRunner,
                       TrivyFsRunner trivyFsRunner,
                       CodeQlRunner codeQlRunner) {
        this.sca = sca;
        this.sast = sast;
        this.secrets = secrets;
        this.osvClient = osvClient;
        this.cycloneDxGenerator = cycloneDxGenerator;
        this.properties = properties;
        this.semgrepRunner = semgrepRunner;
        this.semgrepRulesetService = semgrepRulesetService;
        this.qualityProfileService = qualityProfileService;
        this.osvScannerRunner = osvScannerRunner;
        this.reachabilityAnalyzer = reachabilityAnalyzer;
        this.spotBugsRunner = spotBugsRunner;
        this.trivyFsRunner = trivyFsRunner;
        this.codeQlRunner = codeQlRunner;
    }

    @Override
    public ScanTargetType supports() {
        return ScanTargetType.CODE;
    }

    @Override
    public String name() {
        Set<String> parts = new LinkedHashSet<>();
        parts.add("builtin-code");
        if (semgrepRunner.available()) parts.add("semgrep");
        if (osvScannerRunner.available()) parts.add("osv-scanner");
        if (trivyFsRunner.available()) parts.add("trivy-fs");
        if (spotBugsRunner.available()) parts.add("spotbugs");
        if (codeQlRunner.available()) parts.add("codeql");
        if (!properties.isAirGap()) parts.add("osv");
        return String.join("+", parts);
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public ScanResult scan(ScanRequest request) {
        Path root = Path.of(request.target());
        List<FindingDraft> findings = new ArrayList<>();
        findings.addAll(sca.scanPath(root));
        // Wave 68 — quality profile filter for builtin SAST
        QualityProfileFilter qpFilter = qualityProfileService.filterForScan(request.options());
        findings.addAll(sast.scanPath(root, qpFilter));
        if (request.flag("includeSecrets", true)) {
            findings.addAll(secrets.scanPath(root));
        }
        if (request.flag("semgrep", true) && semgrepRunner.available()) {
            // Wave 67 — options.semgrepConfig / configs / applicationId → --config list
            List<String> configs = semgrepRulesetService.resolveConfigsForScan(request.options());
            findings.addAll(semgrepRunner.scan(root, configs));
        }
        if (request.flag("trivy", true) && trivyFsRunner.available() && !properties.isAirGap()) {
            findings.addAll(trivyFsRunner.scan(root));
        }
        if (request.flag("spotbugs", true) && spotBugsRunner.available()) {
            findings.addAll(spotBugsRunner.scan(root));
        }
        if (request.flag("codeql", true)) {
            findings.addAll(codeQlRunner.scan(root));
        }
        if (request.flag("osvScanner", true) && osvScannerRunner.available() && !properties.isAirGap()) {
            findings.addAll(osvScannerRunner.scan(root));
        } else if (request.flag("osv", true) && !properties.isAirGap()) {
            try {
                Map<String, String> comps = cycloneDxGenerator.extractComponents(
                        cycloneDxGenerator.generateFromPath(root));
                findings.addAll(osvClient.queryComponents(comps));
            } catch (Exception e) {
                log.debug("OSV enrichment skipped: {}", e.getMessage());
            }
        }
        if (request.flag("reachability", true)) {
            findings.addAll(reachabilityAnalyzer.analyze(root, findings));
        }
        findings.addAll(enricherHints(request));
        // Wave 39 — PR/branch changed-files filter (DESIGN M6 diffBase)
        Set<String> changed = resolveChangedPaths(root, request);
        if (!changed.isEmpty()) {
            int before = findings.size();
            findings = findings.stream()
                    .filter(f -> f.getLocation() == null || f.getLocation().isBlank()
                            || pathTouches(f.getLocation(), changed)
                            || f.getCategory() == FindingCategory.INFO)
                    .collect(Collectors.toCollection(ArrayList::new));
            int dropped = Math.max(0, before - findings.size());
            findings.add(0, new FindingDraft()
                    .setTitle("diffBase filter: " + dropped + " findings outside changed files dropped")
                    .setDescription("Scoped to " + changed.size() + " changed paths vs "
                            + request.option("diffBase", request.option("baseRef", "HEAD")))
                    .setSeverity(Severity.INFO)
                    .setCategory(FindingCategory.INFO)
                    .setSubCategory("DIFF_BASE")
                    .setEngineUsed("builtin-code@0.4")
                    .setRawTool("builtin-code")
                    .setFingerprint("diffbase|" + changed.size()));
        }
        return ScanResult.of(findings, name() + "@0.4");
    }

    private Set<String> resolveChangedPaths(Path root, ScanRequest request) {
        Set<String> out = new LinkedHashSet<>();
        String listed = request.option("changedFiles", "");
        if (listed != null && !listed.isBlank()) {
            Arrays.stream(listed.split("[,\\n]"))
                    .map(String::trim)
                    .filter(s -> !s.isBlank())
                    .forEach(out::add);
            return out;
        }
        String base = request.option("diffBase", request.option("baseRef", ""));
        if (base == null || base.isBlank()) return out;
        try {
            Process p = new ProcessBuilder("git", "diff", "--name-only", base)
                    .directory(root.toFile())
                    .redirectErrorStream(true)
                    .start();
            String stdout = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            if (!p.waitFor(20, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                return out;
            }
            for (String line : stdout.split("\n")) {
                String t = line.trim();
                if (!t.isBlank() && !t.startsWith("fatal:")) out.add(t.replace('\\', '/'));
            }
        } catch (Exception e) {
            log.debug("diffBase git failed: {}", e.getMessage());
        }
        return out;
    }

    private static boolean pathTouches(String location, Set<String> changed) {
        String loc = location.replace('\\', '/');
        int colon = loc.lastIndexOf(':');
        if (colon > 0 && loc.substring(colon + 1).chars().allMatch(Character::isDigit)) {
            loc = loc.substring(0, colon);
        }
        for (String c : changed) {
            if (loc.equals(c) || loc.endsWith("/" + c) || loc.contains(c) || c.endsWith(loc)) return true;
        }
        return false;
    }

    /**
     * Honesty hint: when an enricher is explicitly requested (via {@code options.enrichers}
     * or {@code vulnscan.enrichers}) but its underlying tool isn't on PATH, surface an INFO
     * finding instead of silently doing nothing.
     */
    private List<FindingDraft> enricherHints(ScanRequest request) {
        List<FindingDraft> hints = new ArrayList<>();
        Set<String> configured = resolveEnrichers(request);
        if (configured.contains("spotbugs") && !spotBugsRunner.available()) {
            hints.add(new FindingDraft()
                    .setTitle("SpotBugs enricher configured but not available")
                    .setDescription("options.enrichers / vulnscan.enrichers includes 'spotbugs' but the "
                            + "spotbugs binary was not found on PATH — no SpotBugs findings were produced.")
                    .setSeverity(Severity.INFO)
                    .setCategory(FindingCategory.INFO)
                    .setRemediation("Install spotbugs and set vulnscan.tools.spotbugs-path, "
                            + "or remove 'spotbugs' from enrichers.")
                    .setEngineUsed(name() + "@0.3")
                    .setRawTool("enrichers-hint")
                    .setFingerprint("enrichers-hint|spotbugs|" + request.target()));
        }
        return hints;
    }

    private Set<String> resolveEnrichers(ScanRequest request) {
        Set<String> out = new LinkedHashSet<>();
        String raw = request.option("enrichers", "");
        if (raw != null && !raw.isBlank()) {
            for (String s : raw.split(",")) {
                String t = s.trim().toLowerCase(Locale.ROOT);
                if (!t.isEmpty()) out.add(t);
            }
        }
        if (properties.getEnrichers() != null) {
            for (String s : properties.getEnrichers()) {
                if (s != null && !s.isBlank()) out.add(s.trim().toLowerCase(Locale.ROOT));
            }
        }
        return out;
    }
}
