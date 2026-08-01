package com.vulnscan.engine.builtin;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.config.VulnScanProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.yaml.snakeyaml.Yaml;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

@Component
public class BuiltinLicenseEngine {

    private static final Logger log = LoggerFactory.getLogger(BuiltinLicenseEngine.class);

    private static final Set<String> DEFAULT_DENY = Set.of("GPL-3.0", "AGPL-3.0", "SSPL-1.0");
    private static final Set<String> DEFAULT_ALLOW = Set.of("MIT", "APACHE-2.0", "BSD-3-CLAUSE", "BSD-2-CLAUSE", "ISC");

    private final Set<String> deny;
    private final Set<String> allow;

    @Autowired
    public BuiltinLicenseEngine(VulnScanProperties properties) {
        Set<String> loadedDeny = new HashSet<>(DEFAULT_DENY);
        Set<String> loadedAllow = new HashSet<>(DEFAULT_ALLOW);
        String policyPath = properties.getBuiltin().getLicensePolicy();
        if (policyPath != null && !policyPath.isBlank()) {
            Path path = Path.of(policyPath);
            if (Files.exists(path)) {
                try {
                    Yaml yaml = new Yaml();
                    @SuppressWarnings("unchecked")
                    Map<String, Object> doc = yaml.load(Files.readString(path));
                    if (doc != null) {
                        if (doc.get("deny") instanceof List<?> d) {
                            loadedDeny.clear();
                            d.forEach(x -> loadedDeny.add(normalize(String.valueOf(x))));
                        }
                        if (doc.get("allow") instanceof List<?> a) {
                            loadedAllow.clear();
                            a.forEach(x -> loadedAllow.add(normalize(String.valueOf(x))));
                        }
                    }
                    log.info("Loaded license policy from {}", path.toAbsolutePath());
                } catch (Exception e) {
                    log.warn("Failed to load license policy {}; using defaults: {}", policyPath, e.getMessage());
                }
            }
        }
        this.deny = Set.copyOf(loadedDeny);
        this.allow = Set.copyOf(loadedAllow);
    }

    /** Test helper — not used by Spring (private ctor). */
    public static BuiltinLicenseEngine withPolicy(Set<String> deny, Set<String> allow) {
        return new BuiltinLicenseEngine(deny, allow);
    }

    private BuiltinLicenseEngine(Set<String> deny, Set<String> allow) {
        this.deny = deny;
        this.allow = allow;
    }

    public List<FindingDraft> scanPath(Path root) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!Files.exists(root)) {
            return findings;
        }
        try (Stream<Path> walk = Files.walk(root, 3)) {
            walk.filter(Files::isRegularFile)
                    .filter(p -> {
                        String n = p.getFileName().toString().toUpperCase(Locale.ROOT);
                        return n.startsWith("LICENSE") || n.equals("COPYING") || n.equals("PACKAGE.JSON");
                    })
                    .forEach(path -> findings.addAll(inspect(root, path)));
        } catch (Exception e) {
            findings.add(new FindingDraft()
                    .setTitle("License scan incomplete")
                    .setDescription(e.getMessage())
                    .setSeverity(Severity.INFO)
                    .setCategory(FindingCategory.INFO)
                    .setEngineUsed("builtin-license@0.2")
                    .setRawTool("builtin-license"));
        }
        if (findings.isEmpty()) {
            findings.add(new FindingDraft()
                    .setTitle("No license files matched deny list")
                    .setDescription("Policy deny=" + deny + " allow=" + allow)
                    .setSeverity(Severity.INFO)
                    .setCategory(FindingCategory.INFO)
                    .setEngineUsed("builtin-license@0.2")
                    .setRawTool("builtin-license"));
        }
        return findings;
    }

    private List<FindingDraft> inspect(Path root, Path path) {
        List<FindingDraft> findings = new ArrayList<>();
        try {
            String content = Files.readString(path).toUpperCase(Locale.ROOT);
            String rel = root.relativize(path).toString();
            for (String denyId : deny) {
                if (matchesLicense(content, denyId)) {
                    findings.add(new FindingDraft()
                            .setTitle("Denied license detected: " + denyId)
                            .setDescription("License policy deny list matched (" + path.getFileName() + ").")
                            .setSeverity(Severity.HIGH)
                            .setCategory(FindingCategory.LICENSE)
                            .setSubCategory("LICENSE_DENIED")
                            .setLocation(rel)
                            .setRemediation("Replace dependency or obtain legal exception waiver.")
                            .setEngineUsed("builtin-license@0.2")
                            .setRawTool("builtin-license")
                            .setFingerprint("license|" + denyId + "|" + rel));
                }
            }
            // allow list is used for documentation / future fail-on-unknown; no INFO spam
            if (!allow.isEmpty() && findings.isEmpty() && content.contains("LICENSE")) {
                // keep quiet when allow-listed licenses present
            }
        } catch (Exception ignored) {
        }
        return findings;
    }

    private boolean matchesLicense(String contentUpper, String licenseId) {
        String id = normalize(licenseId);
        if (contentUpper.contains(id) || contentUpper.contains(id.replace("-", " "))) {
            return true;
        }
        if (id.startsWith("GPL") && contentUpper.contains("GNU GENERAL PUBLIC LICENSE")
                && contentUpper.contains("VERSION 3")) {
            return true;
        }
        if (id.startsWith("AGPL") && contentUpper.contains("AFFERO")) {
            return true;
        }
        return false;
    }

    public Set<String> denySet() {
        return deny;
    }

    public Set<String> allowSet() {
        return allow;
    }

    private static String normalize(String s) {
        return s == null ? "" : s.trim().toUpperCase(Locale.ROOT);
    }
}
