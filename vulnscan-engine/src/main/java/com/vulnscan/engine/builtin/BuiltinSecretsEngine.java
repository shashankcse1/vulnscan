package com.vulnscan.engine.builtin;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.policy.RulePackService;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Detects secret <em>exposure in repository code</em> — hardcoded credentials and
 * secrets printed/logged to stdout/stderr/loggers. This is leak detection, not vault
 * or secret-management product functionality.
 */
@Component
public class BuiltinSecretsEngine {

    private final RulePackService rulePackService;

    public BuiltinSecretsEngine(RulePackService rulePackService) {
        this.rulePackService = rulePackService;
    }

    private static final Pattern SECRET_NAME = Pattern.compile(
            "(?i)\\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
                    + "private[_-]?key|auth[_-]?token|bearer|credential|client[_-]?secret|"
                    + "session[_-]?key|signing[_-]?key)\\b");

    private static final List<SecretRule> HARDCODED_RULES = List.of(
            new SecretRule("AWS Access Key", Pattern.compile("AKIA[0-9A-Z]{16}"), Severity.CRITICAL, "HARDCODED"),
            new SecretRule("Generic API Key", Pattern.compile("(?i)(api[_-]?key|apikey)\\s*[=:]\\s*['\"]?[A-Za-z0-9_\\-]{16,}"), Severity.HIGH, "HARDCODED"),
            new SecretRule("Private Key Header", Pattern.compile("-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"), Severity.CRITICAL, "HARDCODED"),
            new SecretRule("GitHub Token", Pattern.compile("ghp_[A-Za-z0-9]{20,}"), Severity.CRITICAL, "HARDCODED"),
            new SecretRule("Slack Token", Pattern.compile("xox[baprs]-[A-Za-z0-9-]{10,}"), Severity.HIGH, "HARDCODED"),
            new SecretRule("JWT-like Token", Pattern.compile("eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}"), Severity.HIGH, "HARDCODED"),
            new SecretRule("Hardcoded Credential Assignment",
                    Pattern.compile("(?i)(password|passwd|pwd|secret|token|api[_-]?key|client[_-]?secret)\\s*[=:]\\s*['\"][^'\"]{8,}['\"]"),
                    Severity.HIGH, "HARDCODED")
    );

    /** Calls that write to console / application logs (polyglot). */
    private static final Pattern PRINT_OR_LOG = Pattern.compile(
            "(?i)("
                    + "System\\.(out|err)\\.(print|println|printf|format)\\s*\\("
                    + "|console\\.(log|info|warn|error|debug|trace)\\s*\\("
                    + "|Logger?\\.(info|warn|error|debug|trace|fatal|log)\\s*\\("
                    + "|log\\.(info|warn|error|debug|trace|fatal|print)\\s*\\("
                    + "|logger\\.(info|warn|error|debug|trace|fatal|log)\\s*\\("
                    + "|print(?:ln|f)?\\s*\\("
                    + "|printf\\s*\\("
                    + "|fmt\\.Print(?:ln|f)?\\s*\\("
                    + "|logging\\.(info|warning|error|debug|exception|critical)\\s*\\("
                    + "|NSLog\\s*\\("
                    + "|os\\.log\\s*\\("
                    + "|Rails\\.logger\\.(info|warn|error|debug)\\s*\\("
                    + "|puts\\s+"
                    + "|echo\\s+"
                    + ")"
    );

    public List<FindingDraft> scanPath(Path root) {
        return scanPath(root, null, -1);
    }

    /**
     * @param allowlistPath optional file of substrings/paths to skip
     * @param entropyThreshold Shannon entropy threshold for quoted literals (−1 disables)
     */
    public List<FindingDraft> scanPath(Path root, Path allowlistPath, double entropyThreshold) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!Files.exists(root)) {
            return findings;
        }
        Set<String> allow = loadAllowlist(allowlistPath);
        try (Stream<Path> walk = Files.walk(root)) {
            walk.filter(Files::isRegularFile)
                    .filter(p -> !shouldSkip(p))
                    .filter(p -> !isAllowlisted(root, p, allow))
                    .limit(5000)
                    .forEach(path -> findings.addAll(scanFile(root, path, entropyThreshold)));
        } catch (IOException e) {
            findings.add(new FindingDraft()
                    .setTitle("Secrets scan incomplete")
                    .setDescription(e.getMessage())
                    .setSeverity(Severity.INFO)
                    .setCategory(FindingCategory.INFO)
                    .setEngineUsed("builtin-secrets@0.3")
                    .setRawTool("builtin-secrets"));
        }
        return findings;
    }

    private List<FindingDraft> scanFile(Path root, Path path, double entropyThreshold) {
        List<FindingDraft> findings = new ArrayList<>();
        try {
            List<String> lines = Files.readAllLines(path);
            for (int i = 0; i < lines.size(); i++) {
                String line = lines.get(i);
                String trimmed = line.strip();
                if (trimmed.isEmpty() || isComment(trimmed, path)) {
                    continue;
                }
                for (SecretRule rule : mergedSecretRules()) {
                    Matcher matcher = rule.pattern().matcher(line);
                    if (matcher.find()) {
                        findings.add(finding(root, path, i + 1, rule.name(), rule.severity(), rule.subCategory(),
                                "Potential secret matched rule '" + rule.name() + "'. Value redacted.",
                                redact(matcher.group()),
                                "Remove the credential from source, rotate it, and load it from env/secret store at runtime."));
                    }
                }
                if (entropyThreshold > 0) {
                    Matcher lit = Pattern.compile("(['\"])([A-Za-z0-9+/=_\\-]{16,})\\1").matcher(line);
                    while (lit.find()) {
                        String val = lit.group(2);
                        if (shannon(val) >= entropyThreshold && !looksLikeUuidOrHashPlaceholder(val)) {
                            findings.add(finding(root, path, i + 1, "High-entropy string",
                                    Severity.MEDIUM, "ENTROPY",
                                    "Quoted literal exceeds entropy threshold " + entropyThreshold + ".",
                                    redact(val),
                                    "Confirm whether this is a secret; move secrets to a secret store."));
                        }
                    }
                }
                // Secrets printed / logged (even when the value itself is a variable)
                if (PRINT_OR_LOG.matcher(line).find() && SECRET_NAME.matcher(line).find()) {
                    findings.add(finding(root, path, i + 1,
                            "Secret printed or logged",
                            Severity.CRITICAL,
                            "PRINTED_OR_LOGGED",
                            "Code appears to print or log a secret-named value (password/token/api key/etc.). "
                                    + "This can leak credentials into CI logs, container stdout, and aggregators.",
                            redactSnippet(line),
                            "Never log secrets. Log a redacted marker or omit the field; use structured logging with allowlists."));
                }
                // Literal secret-looking strings inside print/log calls
                if (PRINT_OR_LOG.matcher(line).find()) {
                    for (SecretRule rule : HARDCODED_RULES) {
                        if ("Hardcoded Credential Assignment".equals(rule.name())) {
                            continue;
                        }
                        Matcher matcher = rule.pattern().matcher(line);
                        if (matcher.find()) {
                            findings.add(finding(root, path, i + 1,
                                    rule.name() + " printed/logged",
                                    Severity.CRITICAL,
                                    "PRINTED_OR_LOGGED",
                                    "A " + rule.name() + " appears inside a print/log statement.",
                                    redact(matcher.group()),
                                    "Remove the secret from the log statement and rotate the credential."));
                        }
                    }
                }
            }
        } catch (Exception ignored) {
            // binary or unreadable
        }
        return findings;
    }

    private List<SecretRule> mergedSecretRules() {
        List<SecretRule> rules = new ArrayList<>(HARDCODED_RULES);
        List<RulePackService.ExecutableRule> pack = rulePackService.executableRules("secrets");
        if (pack != null) {
            for (RulePackService.ExecutableRule er : pack) {
                for (Pattern p : er.patterns()) {
                    rules.add(new SecretRule(er.id(), p, er.severity(), "HARDCODED"));
                }
            }
        }
        return rules;
    }

    private FindingDraft finding(Path root, Path path, int line, String title, Severity severity,
                                 String subCategory, String description, String evidence, String remediation) {
        String loc = root.relativize(path) + ":" + line;
        return new FindingDraft()
                .setTitle(title)
                .setDescription(description)
                .setSeverity(severity)
                .setCategory(FindingCategory.SECRET)
                .setSubCategory(subCategory)
                .setLocation(loc)
                .setRemediation(remediation)
                .setRedacted(true)
                .setRawEvidence(evidence)
                .setEngineUsed("builtin-secrets@0.3")
                .setRawTool("builtin-secrets")
                .setFingerprint("secret|" + subCategory + "|" + title + "|" + loc);
    }

    private Set<String> loadAllowlist(Path allowlistPath) {
        Set<String> allow = new HashSet<>();
        if (allowlistPath == null || !Files.isRegularFile(allowlistPath)) return allow;
        try {
            for (String line : Files.readAllLines(allowlistPath)) {
                String t = line.strip();
                if (!t.isEmpty() && !t.startsWith("#")) allow.add(t);
            }
        } catch (Exception ignored) {
        }
        return allow;
    }

    private boolean isAllowlisted(Path root, Path path, Set<String> allow) {
        if (allow.isEmpty()) return false;
        String rel = root.relativize(path).toString().replace('\\', '/');
        String abs = path.toString().replace('\\', '/');
        for (String a : allow) {
            if (rel.contains(a) || abs.contains(a) || rel.endsWith(a)) return true;
        }
        return false;
    }

    private double shannon(String s) {
        int[] freq = new int[256];
        for (int i = 0; i < s.length(); i++) {
            freq[s.charAt(i) & 0xff]++;
        }
        double ent = 0;
        for (int f : freq) {
            if (f == 0) continue;
            double p = (double) f / s.length();
            ent -= p * (Math.log(p) / Math.log(2));
        }
        return ent;
    }

    private boolean looksLikeUuidOrHashPlaceholder(String val) {
        return val.matches("(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
                || val.matches("(?i)0{8,}|f{8,}|x{8,}");
    }

    private boolean isComment(String trimmed, Path path) {
        String name = path.getFileName().toString().toLowerCase(Locale.ROOT);
        if (trimmed.startsWith("//") || trimmed.startsWith("#") || trimmed.startsWith("*")
                || trimmed.startsWith("/*") || trimmed.startsWith("--")) {
            return true;
        }
        // Python/Ruby docstring-ish single-line comments already covered by #
        return name.endsWith(".md") || name.endsWith(".txt");
    }

    private boolean shouldSkip(Path path) {
        String p = path.toString().replace('\\', '/');
        return p.contains("/.git/") || p.contains("/node_modules/") || p.contains("/target/")
                || p.contains("/.venv/") || p.contains("/vendor/") || p.contains("/dist/")
                || p.contains("/build/") || p.endsWith(".jar") || p.endsWith(".class")
                || p.endsWith(".png") || p.endsWith(".jpg") || p.endsWith(".min.js");
    }

    private String redact(String value) {
        if (value == null || value.length() <= 8) {
            return "****";
        }
        return value.substring(0, 4) + "…" + value.substring(value.length() - 4);
    }

    private String redactSnippet(String line) {
        String s = line.strip();
        if (s.length() > 120) {
            s = s.substring(0, 120) + "…";
        }
        // Replace quoted literals with redacted markers so plaintext secrets never persist
        return s.replaceAll("(['\"])[^'\"]{6,}\\1", "$1****$1");
    }

    private record SecretRule(String name, Pattern pattern, Severity severity, String subCategory) {
    }
}
