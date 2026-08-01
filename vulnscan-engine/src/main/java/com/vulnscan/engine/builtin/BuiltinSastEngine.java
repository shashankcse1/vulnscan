package com.vulnscan.engine.builtin;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.policy.QualityProfileFilter;
import com.vulnscan.engine.policy.RulePackService;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import java.util.stream.Stream;

@Component
public class BuiltinSastEngine {

    private static final List<SastRule> HARDCODED = List.of(
            new SastRule("builtin:sql-injection-sink", "SQL Injection sink",
                    Pattern.compile("(?i)(executeQuery|raw\\(|cursor\\.execute)\\s*\\(.*\\+"),
                    Severity.HIGH, "CWE-89", "JAVA,PYTHON"),
            new SastRule("builtin:command-injection", "Command injection",
                    Pattern.compile("(?i)(Runtime\\.getRuntime\\(\\)\\.exec|os\\.system|child_process\\.exec)\\s*\\("),
                    Severity.CRITICAL, "CWE-78", "JAVA,PYTHON,JAVASCRIPT"),
            new SastRule("builtin:hardcoded-password", "Hardcoded password",
                    Pattern.compile("(?i)(password|passwd)\\s*=\\s*\"[^\"]+\""),
                    Severity.HIGH, "CWE-798", "ANY"),
            new SastRule("builtin:insecure-tls", "Insecure TLS disable",
                    Pattern.compile("(?i)InsecureSkipVerify\\s*:\\s*true|verify\\s*=\\s*False"),
                    Severity.MEDIUM, "CWE-295", "GO,PYTHON"),
            new SastRule("builtin:eval-usage", "Eval usage",
                    Pattern.compile("(?i)\\beval\\s*\\("),
                    Severity.HIGH, "CWE-95", "JAVASCRIPT,PYTHON")
    );

    private final RulePackService rulePackService;

    public BuiltinSastEngine(RulePackService rulePackService) {
        this.rulePackService = rulePackService;
    }

    public List<FindingDraft> scanPath(Path root) {
        return scanPath(root, QualityProfileFilter.disabled());
    }

    /** Wave 68 — honor quality profile filter (active rules + severity overrides). */
    public List<FindingDraft> scanPath(Path root, QualityProfileFilter filter) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!Files.exists(root)) {
            return findings;
        }
        QualityProfileFilter f = filter == null ? QualityProfileFilter.disabled() : filter;
        List<SastRule> rules = mergedRules(f);
        try (Stream<Path> walk = Files.walk(root)) {
            walk.filter(Files::isRegularFile)
                    .filter(this::isSource)
                    .limit(3000)
                    .forEach(path -> findings.addAll(scanFile(root, path, rules)));
        } catch (Exception e) {
            findings.add(new FindingDraft()
                    .setTitle("SAST incomplete")
                    .setDescription(e.getMessage())
                    .setSeverity(Severity.INFO)
                    .setCategory(FindingCategory.INFO)
                    .setEngineUsed("builtin-sast@0.2")
                    .setRawTool("builtin-sast"));
        }
        return findings;
    }

    private List<SastRule> mergedRules(QualityProfileFilter filter) {
        List<SastRule> rules = new ArrayList<>();
        for (SastRule r : HARDCODED) {
            if (!filter.allows(r.ruleKey())) continue;
            rules.add(withOverride(r, filter));
        }
        List<RulePackService.ExecutableRule> pack = rulePackService.executableRules("sast");
        if (pack != null) {
            for (RulePackService.ExecutableRule er : pack) {
                if (!filter.allows(er.id())) continue;
                for (Pattern p : er.patterns()) {
                    SastRule base = new SastRule(er.id(), er.id(), p, er.severity(), null, er.languages());
                    rules.add(withOverride(base, filter));
                }
            }
        }
        return rules;
    }

    private SastRule withOverride(SastRule r, QualityProfileFilter filter) {
        String ov = filter.severityOverride(r.ruleKey());
        if (ov == null || ov.isBlank()) return r;
        try {
            return new SastRule(r.ruleKey(), r.name(), r.pattern(), Severity.valueOf(ov.toUpperCase(Locale.ROOT)),
                    r.cwe(), r.languages());
        } catch (Exception e) {
            return r;
        }
    }

    private List<FindingDraft> scanFile(Path root, Path path, List<SastRule> rules) {
        List<FindingDraft> findings = new ArrayList<>();
        String fileLang = languageOf(path);
        try {
            List<String> lines = Files.readAllLines(path);
            for (int i = 0; i < lines.size(); i++) {
                String line = lines.get(i);
                for (SastRule rule : rules) {
                    if (!languageMatches(rule.languages(), fileLang)) continue;
                    if (rule.pattern().matcher(line).find()) {
                        findings.add(new FindingDraft()
                                .setTitle(rule.name())
                                .setDescription("Pattern-based SAST finding (builtin + rule packs).")
                                .setSeverity(rule.severity())
                                .setCategory(FindingCategory.SAST)
                                .setCweId(rule.cwe())
                                .setLanguage(rule.languages())
                                .setLocation(root.relativize(path) + ":" + (i + 1))
                                .setRemediation("Review and sanitize untrusted input; avoid dangerous sinks.")
                                .setEngineUsed("builtin-sast@0.2")
                                .setRawTool("builtin-sast")
                                .setFingerprint("sast|" + rule.ruleKey() + "|" + root.relativize(path) + "|" + (i + 1)));
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return findings;
    }

    private boolean languageMatches(String ruleLangs, String fileLang) {
        if (ruleLangs == null || ruleLangs.isBlank() || "ANY".equalsIgnoreCase(ruleLangs)) return true;
        if (fileLang == null) return true;
        String upper = ruleLangs.toUpperCase(Locale.ROOT);
        return upper.contains(fileLang.toUpperCase(Locale.ROOT));
    }

    private String languageOf(Path path) {
        String name = path.getFileName().toString().toLowerCase(Locale.ROOT);
        if (name.endsWith(".java")) return "JAVA";
        if (name.endsWith(".js") || name.endsWith(".jsx") || name.endsWith(".ts") || name.endsWith(".tsx")) {
            return "JAVASCRIPT";
        }
        if (name.endsWith(".py")) return "PYTHON";
        if (name.endsWith(".go")) return "GO";
        if (name.endsWith(".kt")) return "KOTLIN";
        return null;
    }

    private boolean isSource(Path path) {
        String name = path.getFileName().toString().toLowerCase();
        String p = path.toString().replace('\\', '/');
        if (p.contains("/.git/") || p.contains("/node_modules/") || p.contains("/target/")) {
            return false;
        }
        return name.endsWith(".java") || name.endsWith(".js") || name.endsWith(".ts")
                || name.endsWith(".py") || name.endsWith(".go") || name.endsWith(".kt")
                || name.endsWith(".jsx") || name.endsWith(".tsx");
    }

    private record SastRule(String ruleKey, String name, Pattern pattern, Severity severity, String cwe, String languages) {
    }
}
