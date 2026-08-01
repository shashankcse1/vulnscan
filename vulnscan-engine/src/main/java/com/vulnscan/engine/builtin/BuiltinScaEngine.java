package com.vulnscan.engine.builtin;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Language-independent SCA using lockfile/manifest parsing.
 * Uses a curated known-vulnerable package table as offline fallback (air-gap safe).
 * When online OSV is unavailable, still produces actionable findings.
 */
@Component
public class BuiltinScaEngine {

    private static final Map<String, KnownVuln> KNOWN = Map.ofEntries(
            Map.entry("log4j-core:2.14.1", new KnownVuln("CVE-2021-44228", Severity.CRITICAL, "MAVEN", "JAVA",
                    "Log4Shell RCE", "Upgrade to 2.17.1+")),
            Map.entry("commons-collections:3.2.1", new KnownVuln("CVE-2015-6420", Severity.HIGH, "MAVEN", "JAVA",
                    "Unsafe deserialization", "Upgrade to 3.2.2+")),
            Map.entry("lodash:4.17.20", new KnownVuln("CVE-2021-23337", Severity.HIGH, "NPM", "JAVASCRIPT",
                    "Command injection via template", "Upgrade to 4.17.21+")),
            Map.entry("minimist:1.2.5", new KnownVuln("CVE-2021-44906", Severity.CRITICAL, "NPM", "JAVASCRIPT",
                    "Prototype pollution", "Upgrade to 1.2.6+")),
            Map.entry("django:3.2.0", new KnownVuln("CVE-2022-34265", Severity.HIGH, "PIP", "PYTHON",
                    "SQL injection in Trunc/Extract", "Upgrade to 3.2.14+")),
            Map.entry("requests:2.19.0", new KnownVuln("CVE-2018-18074", Severity.MEDIUM, "PIP", "PYTHON",
                    "Credential leakage", "Upgrade to 2.20.0+")),
            Map.entry("golang.org/x/text:0.3.0", new KnownVuln("CVE-2020-14040", Severity.MEDIUM, "GO_MOD", "GO",
                    "Forbidden bypass", "Upgrade x/text")),
            Map.entry("spring-web:5.3.13", new KnownVuln("CVE-2022-22965", Severity.CRITICAL, "MAVEN", "JAVA",
                    "Spring4Shell", "Upgrade Spring Framework"))
    );

    public List<FindingDraft> scanPath(Path root) {
        List<FindingDraft> findings = new ArrayList<>();
        Map<String, String> packages = new LinkedHashMap<>();
        packages.putAll(parseMaven(root));
        packages.putAll(parseNpm(root));
        packages.putAll(parsePip(root));
        packages.putAll(parseGo(root));

        for (Map.Entry<String, String> entry : packages.entrySet()) {
            String key = entry.getKey() + ":" + entry.getValue();
            KnownVuln vuln = KNOWN.get(key);
            if (vuln != null) {
                findings.add(new FindingDraft()
                        .setTitle(vuln.title() + " in " + entry.getKey())
                        .setDescription("Known vulnerable dependency detected by builtin SCA.")
                        .setSeverity(vuln.severity())
                        .setCategory(FindingCategory.SCA)
                        .setCveId(vuln.cve())
                        .setPackageName(entry.getKey())
                        .setPackageVersion(entry.getValue())
                        .setEcosystem(vuln.ecosystem())
                        .setLanguage(vuln.language())
                        .setLocation(key)
                        .setRemediation(vuln.remediation())
                        .setKev(vuln.cve().equals("CVE-2021-44228") || vuln.cve().equals("CVE-2022-22965"))
                        .setEngineUsed("builtin-sca@0.1")
                        .setRawTool("builtin-sca")
                        .setFingerprint("sca|" + vuln.cve() + "|" + key));
            }

            // typosquat / suspicious name heuristic
            if (looksTyposquat(entry.getKey())) {
                findings.add(new FindingDraft()
                        .setTitle("Suspicious package name: " + entry.getKey())
                        .setDescription("Package name resembles a popular library (possible typosquat).")
                        .setSeverity(Severity.HIGH)
                        .setCategory(FindingCategory.MALICIOUS_PACKAGE)
                        .setPackageName(entry.getKey())
                        .setPackageVersion(entry.getValue())
                        .setLocation(key)
                        .setRemediation("Verify package publisher and expected name spelling.")
                        .setEngineUsed("builtin-malware-pkg@0.1")
                        .setRawTool("builtin-malware-pkg")
                        .setFingerprint("malware|" + entry.getKey()));
            } else if (looksLikeBrandjack(entry.getKey())) {
                // Simple "brandjack" heuristic: names that mimic a popular brand via a
                // near-miss spelling (1-char edit) or a common decoy affix (-js / node-).
                findings.add(new FindingDraft()
                        .setTitle("Possible brandjack package name: " + entry.getKey())
                        .setDescription("Package name closely mimics a popular library brand "
                                + "(near-miss spelling or decoy prefix/suffix) — a common malicious-package pattern.")
                        .setSeverity(Severity.HIGH)
                        .setCategory(FindingCategory.MALICIOUS_PACKAGE)
                        .setPackageName(entry.getKey())
                        .setPackageVersion(entry.getValue())
                        .setLocation(key)
                        .setRemediation("Verify this is the intended package; check publisher and download counts.")
                        .setEngineUsed("builtin-malware-pkg@0.1")
                        .setRawTool("builtin-malware-pkg")
                        .setFingerprint("malware|brandjack|" + entry.getKey()));
            }
        }

        if (findings.isEmpty() && !packages.isEmpty()) {
            findings.add(new FindingDraft()
                    .setTitle("SCA completed — no known vulnerable matches in offline DB")
                    .setDescription("Parsed " + packages.size() + " packages. Connect OSV cache for fuller coverage.")
                    .setSeverity(Severity.INFO)
                    .setCategory(FindingCategory.INFO)
                    .setEngineUsed("builtin-sca@0.1")
                    .setRawTool("builtin-sca"));
        }
        return findings;
    }

    private Map<String, String> parseMaven(Path root) {
        Map<String, String> result = new LinkedHashMap<>();
        Path pom = root.resolve("pom.xml");
        if (!Files.exists(pom)) {
            return result;
        }
        try {
            String content = Files.readString(pom);
            Pattern p = Pattern.compile(
                    "<dependency>\\s*<groupId>([^<]+)</groupId>\\s*<artifactId>([^<]+)</artifactId>\\s*<version>([^<]+)</version>",
                    Pattern.DOTALL);
            Matcher m = p.matcher(content);
            while (m.find()) {
                result.put(m.group(2).trim(), m.group(3).trim());
            }
        } catch (IOException ignored) {
        }
        return result;
    }

    private Map<String, String> parseNpm(Path root) {
        Map<String, String> result = new LinkedHashMap<>();
        for (String name : List.of("package-lock.json", "package.json")) {
            Path file = root.resolve(name);
            if (!Files.exists(file)) {
                continue;
            }
            try {
                String content = Files.readString(file);
                Pattern p = Pattern.compile("\"([@A-Za-z0-9._\\-/]+)\"\\s*:\\s*\"\\^?v?([0-9]+\\.[0-9]+\\.[0-9]+[^\"]*)\"");
                Matcher m = p.matcher(content);
                while (m.find()) {
                    String pkg = m.group(1);
                    if (!pkg.equals("name") && !pkg.contains("resolved")) {
                        result.putIfAbsent(pkg.contains("/") ? pkg.substring(pkg.lastIndexOf('/') + 1) : pkg, m.group(2));
                    }
                }
            } catch (IOException ignored) {
            }
        }
        return result;
    }

    private Map<String, String> parsePip(Path root) {
        Map<String, String> result = new LinkedHashMap<>();
        Path req = root.resolve("requirements.txt");
        if (!Files.exists(req)) {
            return result;
        }
        try {
            for (String line : Files.readAllLines(req)) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                String[] parts = line.split("==");
                if (parts.length == 2) {
                    result.put(parts[0].trim().toLowerCase(), parts[1].trim());
                }
            }
        } catch (IOException ignored) {
        }
        return result;
    }

    private Map<String, String> parseGo(Path root) {
        Map<String, String> result = new LinkedHashMap<>();
        Path mod = root.resolve("go.mod");
        if (!Files.exists(mod)) {
            return result;
        }
        try {
            Pattern p = Pattern.compile("^\\s*([\\w./\\-]+)\\s+v([0-9][^\\s]+)$");
            try (Stream<String> lines = Files.lines(mod)) {
                lines.forEach(line -> {
                    Matcher m = p.matcher(line);
                    if (m.find()) {
                        result.put(m.group(1), m.group(2));
                    }
                });
            }
        } catch (IOException ignored) {
        }
        return result;
    }

    private boolean looksTyposquat(String name) {
        String n = name.toLowerCase();
        return n.equals("lodahs") || n.equals("react-nativve") || n.equals("reqeusts")
                || n.equals("colourama") || n.equals("dajngo");
    }

    private static final List<String> BRANDJACK_TARGETS = List.of("react", "lodash", "express");

    /**
     * Flags names that mimic a well-known package via a decoy affix ({@code -js}/{@code js}
     * suffix, {@code node-}/{@code -node} prefix/suffix) or a single-character edit from the
     * brand name itself. Exact matches to the real package name are never flagged.
     */
    private boolean looksLikeBrandjack(String name) {
        String n = name.toLowerCase();
        for (String brand : BRANDJACK_TARGETS) {
            if (n.equals(brand)) {
                continue;
            }
            if (n.equals(brand + "-js") || n.equals(brand + "js")
                    || n.equals("node-" + brand) || n.equals(brand + "-node")) {
                return true;
            }
            if (isSingleEditAway(n, brand)) {
                return true;
            }
        }
        return false;
    }

    /** Cheap edit-distance-<=1 check (insert/delete/substitute) — good enough for a small heuristic. */
    private static boolean isSingleEditAway(String a, String b) {
        if (a.equals(b) || Math.abs(a.length() - b.length()) > 1) {
            return false;
        }
        int i = 0, j = 0, edits = 0;
        while (i < a.length() && j < b.length()) {
            if (a.charAt(i) == b.charAt(j)) {
                i++;
                j++;
                continue;
            }
            if (++edits > 1) {
                return false;
            }
            if (a.length() == b.length()) {
                i++;
                j++;
            } else if (a.length() > b.length()) {
                i++;
            } else {
                j++;
            }
        }
        edits += (a.length() - i) + (b.length() - j);
        return edits == 1;
    }

    private record KnownVuln(String cve, Severity severity, String ecosystem, String language,
                             String title, String remediation) {
    }
}
