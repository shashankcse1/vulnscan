package com.vulnscan.engine.fix;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.entity.FindingEntity;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Applies trusted dependency version bumps from SCA remediations into manifest text.
 * Skips when no fixed version can be parsed — never invents versions.
 */
@Component
public class ManifestPatcher {

    private static final Pattern UPGRADE_TO = Pattern.compile(
            "(?i)(?:upgrade|update|bump)\\s+(?:to\\s+)?(?:version\\s+)?([0-9][A-Za-z0-9._+-]*)");
    private static final Pattern TO_VERSION = Pattern.compile(
            "(?i)\\bto\\s+([0-9][A-Za-z0-9._+-]*)\\b");

    public record Patch(String path, String content, String packageName, String fromVersion, String toVersion) {}

    public List<Patch> buildPatches(List<FindingEntity> findings, Map<String, String> currentFiles) {
        Map<String, String> working = new LinkedHashMap<>(currentFiles);
        List<Patch> applied = new ArrayList<>();
        for (FindingEntity f : findings) {
            if (f.getCategory() != FindingCategory.SCA && f.getCategory() != FindingCategory.CVE) continue;
            String pkg = f.getPackageName();
            String fixed = extractFixedVersion(f.getRemediation());
            if (pkg == null || pkg.isBlank() || fixed == null) continue;
            String simple = simpleName(pkg);
            for (Map.Entry<String, String> e : working.entrySet()) {
                String path = e.getKey();
                String next = bump(path, e.getValue(), simple, pkg, f.getPackageVersion(), fixed);
                if (next != null && !next.equals(e.getValue())) {
                    working.put(path, next);
                    applied.add(new Patch(path, next, pkg, f.getPackageVersion(), fixed));
                    break;
                }
            }
        }
        return applied;
    }

    public String extractFixedVersion(String remediation) {
        if (remediation == null || remediation.isBlank()) return null;
        Matcher m = UPGRADE_TO.matcher(remediation);
        if (m.find()) return m.group(1);
        m = TO_VERSION.matcher(remediation);
        if (m.find()) return m.group(1);
        return null;
    }

    private String bump(String path, String content, String simple, String fullPkg,
                        String from, String to) {
        String lower = path.toLowerCase(Locale.ROOT);
        if (lower.endsWith("pom.xml")) {
            return bumpMaven(content, simple, from, to);
        }
        if (lower.endsWith("package.json")) {
            return bumpNpm(content, simple, from, to);
        }
        if (lower.endsWith("requirements.txt") || lower.endsWith("requirements-dev.txt")) {
            return bumpPip(content, simple, from, to);
        }
        if (lower.endsWith("go.mod")) {
            return bumpGo(content, fullPkg, simple, from, to);
        }
        return null;
    }

    private String bumpMaven(String content, String artifactId, String from, String to) {
        Pattern block = Pattern.compile(
                "(?s)(<dependency>\\s*<groupId>[^<]+</groupId>\\s*<artifactId>"
                        + Pattern.quote(artifactId)
                        + "</artifactId>\\s*<version>)([^<]+)(</version>)");
        Matcher m = block.matcher(content);
        if (m.find()) {
            String current = m.group(2).trim();
            if (from != null && !from.isBlank() && !current.equals(from) && !current.contains("${")) {
                // still allow bump when versions differ slightly
            }
            if (current.contains("${")) return null;
            return m.replaceFirst(Matcher.quoteReplacement(m.group(1) + to + m.group(3)));
        }
        return null;
    }

    private String bumpNpm(String content, String name, String from, String to) {
        Pattern p = Pattern.compile("(\"" + Pattern.quote(name) + "\"\\s*:\\s*\")([^\"]+)(\")");
        Matcher m = p.matcher(content);
        if (m.find()) {
            return m.replaceFirst(Matcher.quoteReplacement(m.group(1) + to + m.group(3)));
        }
        return null;
    }

    private String bumpPip(String content, String name, String from, String to) {
        Pattern p = Pattern.compile("(?im)^(" + Pattern.quote(name) + ")\\s*==\\s*([^\\s#]+)");
        Matcher m = p.matcher(content);
        if (m.find()) {
            return m.replaceFirst(Matcher.quoteReplacement(m.group(1) + "==" + to));
        }
        return null;
    }

    private String bumpGo(String content, String fullPkg, String simple, String from, String to) {
        String module = fullPkg.contains("/") ? fullPkg : null;
        if (module != null) {
            Pattern p = Pattern.compile("(?m)^(\\s*" + Pattern.quote(module) + "\\s+)(v?[0-9][^\\s]*)");
            Matcher m = p.matcher(content);
            if (m.find()) {
                String ver = to.startsWith("v") ? to : "v" + to;
                return m.replaceFirst(Matcher.quoteReplacement(m.group(1) + ver));
            }
        }
        return null;
    }

    private String simpleName(String pkg) {
        String s = pkg.contains(":") ? pkg.substring(pkg.lastIndexOf(':') + 1) : pkg;
        if (s.contains("/")) s = s.substring(s.lastIndexOf('/') + 1);
        return s;
    }
}
