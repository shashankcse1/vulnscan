package com.vulnscan.engine.reachability;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import org.springframework.stereotype.Component;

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
 * Reachability: marks SCA findings reachable when import/require evidence matches package names.
 */
@Component
public class ReachabilityAnalyzer {

    private static final List<Pattern> IMPORT_PATTERNS = List.of(
            Pattern.compile("(?m)^\\s*import\\s+(?:static\\s+)?([a-zA-Z0-9_.]+)"),
            Pattern.compile("(?m)^\\s*from\\s+([a-zA-Z0-9_.]+)\\s+import\\b"),
            Pattern.compile("(?m)^\\s*import\\s+([a-zA-Z0-9_.]+)\\b"),
            Pattern.compile("(?m)require\\(\\s*['\"]([^'\"]+)['\"]\\s*\\)"),
            Pattern.compile("(?m)from\\s+['\"]([^'\"]+)['\"]"),
            Pattern.compile("(?m)^\\s*import\\s+([a-zA-Z0-9_./-]+)"),
            Pattern.compile("(?m)^\\s*using\\s+([a-zA-Z0-9_.]+)\\s*;")
    );

    public List<FindingDraft> analyze(Path root, List<FindingDraft> existing) {
        List<FindingDraft> extra = new ArrayList<>();
        Set<String> imports = loadImports(root);
        Set<String> sourceBlob = loadSourceBlob(root);
        for (FindingDraft f : existing) {
            if (f.getCategory() != FindingCategory.SCA && f.getCategory() != FindingCategory.CVE) {
                continue;
            }
            String pkg = f.getPackageName();
            if (pkg == null || pkg.isBlank()) continue;
            final String group = pkg.contains(":")
                    ? pkg.substring(0, pkg.indexOf(':')).toLowerCase(Locale.ROOT)
                    : "";
            String candidate = pkg.contains(":") ? pkg.substring(pkg.lastIndexOf(':') + 1) : pkg;
            final String simple = candidate.contains("/")
                    ? candidate.substring(candidate.lastIndexOf('/') + 1)
                    : candidate;
            final String pkgLower = pkg.toLowerCase(Locale.ROOT);
            final String simpleLower = simple.toLowerCase(Locale.ROOT);
            // Require import/require evidence — no bare sourceBlob.contains(package) (FP-prone).
            boolean reachable = simpleLower.length() >= 3 && imports.stream().anyMatch(i ->
                    matchesImport(i, simpleLower, pkgLower, group));
            if (!reachable && simpleLower.length() >= 3) {
                reachable = sourceBlob.stream().anyMatch(s ->
                        s.contains("import " + simpleLower)
                                || s.contains("from " + simpleLower)
                                || (!group.isBlank() && s.contains("import " + group))
                                || s.contains("require(\"" + simpleLower)
                                || s.contains("require('" + simpleLower)
                                || s.contains("using " + simpleLower));
            }
            if (reachable) {
                f.setSubCategory(f.getSubCategory() == null ? "REACHABLE" : f.getSubCategory() + "|REACHABLE");
                f.setComplianceTags((f.getComplianceTags() == null ? "" : f.getComplianceTags() + "|") + "REACHABLE");
                if (f.getSeverity() == Severity.MEDIUM) {
                    f.setSeverity(Severity.HIGH);
                }
            } else if (f.getCategory() == FindingCategory.SCA) {
                extra.add(new FindingDraft()
                        .setTitle("Possibly unreachable dependency: " + pkg)
                        .setDescription("Package appears in manifests/SCA but no import/usage evidence in scanned source.")
                        .setSeverity(Severity.INFO)
                        .setCategory(FindingCategory.INFO)
                        .setSubCategory("REACHABILITY_UNKNOWN")
                        .setPackageName(pkg)
                        .setPackageVersion(f.getPackageVersion())
                        .setLocation(f.getLocation())
                        .setRemediation("Confirm with call-graph tooling; still patch if transitively loaded at runtime.")
                        .setEngineUsed("builtin-reachability@0.2")
                        .setRawTool("builtin-reachability")
                        .setFingerprint("reach|" + pkg + "|" + f.getPackageVersion()));
            }
        }
        return extra;
    }

    static boolean matchesImport(String importPath, String simpleLower, String pkgLower, String group) {
        if (importPath == null || importPath.isBlank()) return false;
        String i = importPath.toLowerCase(Locale.ROOT);
        if (i.equals(simpleLower) || i.equals(pkgLower)) return true;
        if (i.endsWith("." + simpleLower) || i.contains("." + simpleLower + ".")) return true;
        if (i.contains("/" + simpleLower) || i.startsWith(simpleLower + "/")) return true;
        if (!group.isBlank() && (i.equals(group) || i.startsWith(group + ".") || i.startsWith(group + "/"))) {
            return true;
        }
        // npm-style @scope/pkg or scoped require
        return i.startsWith(pkgLower + "/") || i.startsWith(pkgLower + ".");
    }

    private Set<String> loadImports(Path root) {
        Set<String> imports = new HashSet<>();
        if (!Files.exists(root)) return imports;
        try (Stream<Path> walk = Files.walk(root, 6)) {
            walk.filter(Files::isRegularFile)
                    .filter(this::isSource)
                    .filter(p -> !isTestPath(p))
                    .limit(2000)
                    .forEach(p -> {
                        try {
                            String text = Files.readString(p);
                            for (Pattern pat : IMPORT_PATTERNS) {
                                Matcher m = pat.matcher(text);
                                while (m.find()) {
                                    imports.add(m.group(1).toLowerCase(Locale.ROOT));
                                }
                            }
                        } catch (Exception ignored) {
                        }
                    });
        } catch (Exception ignored) {
        }
        return imports;
    }

    private Set<String> loadSourceBlob(Path root) {
        Set<String> blobs = new HashSet<>();
        if (!Files.exists(root)) return blobs;
        try (Stream<Path> walk = Files.walk(root, 6)) {
            walk.filter(Files::isRegularFile)
                    .filter(this::isSource)
                    .filter(p -> !isTestPath(p))
                    .limit(2000)
                    .forEach(p -> {
                        try {
                            blobs.add(Files.readString(p).toLowerCase(Locale.ROOT));
                        } catch (Exception ignored) {
                        }
                    });
        } catch (Exception ignored) {
        }
        return blobs;
    }

    private boolean isSource(Path p) {
        String n = p.getFileName().toString().toLowerCase(Locale.ROOT);
        return n.endsWith(".java") || n.endsWith(".kt") || n.endsWith(".js")
                || n.endsWith(".ts") || n.endsWith(".tsx") || n.endsWith(".jsx")
                || n.endsWith(".py") || n.endsWith(".go") || n.endsWith(".cs")
                || n.endsWith(".rb") || n.endsWith(".php");
    }

    private boolean isTestPath(Path p) {
        String s = p.toString().replace('\\', '/').toLowerCase(Locale.ROOT);
        return s.contains("/test/") || s.contains("/tests/") || s.contains("/__tests__/");
    }
}
