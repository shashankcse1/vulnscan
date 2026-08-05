package com.vulnscan.engine.builtin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.external.DockleCatalogSyncService;
import com.vulnscan.engine.external.ProcessRunner;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Production builtin container analysis used when Trivy/Grype are unavailable.
 * <p>
 * Capabilities:
 * <ul>
 *   <li>Local OCI layout / docker save tar directory inspection</li>
 *   <li>{@code docker/podman image inspect} when the daemon/CLI is available</li>
 *   <li>Image reference policy checks (digest pin, latest tag)</li>
 * </ul>
 * Does not invent CVEs for image name substrings.
 */
@Component
public class BuiltinContainerEngine {

    private static final Pattern PKG_LINE = Pattern.compile(
            "^([a-zA-Z0-9+._/-]+)\\s+([0-9][a-zA-Z0-9+._:~-]*)$");

    private final ProcessRunner processRunner;
    private final ObjectMapper mapper = new ObjectMapper();
    private final BuiltinScaEngine scaEngine;
    private final DockleCatalogSyncService dockleCatalogSync;

    public BuiltinContainerEngine(ProcessRunner processRunner,
                                  BuiltinScaEngine scaEngine,
                                  @Autowired(required = false) DockleCatalogSyncService dockleCatalogSync) {
        this.processRunner = processRunner;
        this.scaEngine = scaEngine;
        this.dockleCatalogSync = dockleCatalogSync;
    }

    public List<FindingDraft> scanImage(String image) {
        List<FindingDraft> findings = new ArrayList<>();
        String ref = image == null ? "" : image.trim();
        findings.addAll(referencePolicyFindings(ref));

        Path asPath = Path.of(ref);
        if (Files.exists(asPath)) {
            findings.addAll(scanLocalArtifact(asPath));
            return enrichFindings(findings);
        }

        if (processRunner.commandExists("docker")) {
            findings.addAll(inspectWithCli("docker", ref));
        } else if (processRunner.commandExists("podman")) {
            findings.addAll(inspectWithCli("podman", ref));
        } else {
            findings.add(new FindingDraft()
                    .setTitle("No local image artifact and no docker/podman CLI")
                    .setDescription("Builtin container engine could not inspect layers. "
                            + "Install Trivy or docker/podman, or pass a local OCI dir/tar path.")
                    .setSeverity(Severity.MEDIUM)
                    .setCategory(FindingCategory.INFO)
                    .setLocation(ref)
                    .setRemediation("Install trivy, or provide a local image tarball/OCI layout path.")
                    .setEngineUsed("builtin-container@0.1")
                    .setRawTool("builtin-container")
                    .setFingerprint("container|unavailable|" + ref));
        }
        return enrichFindings(findings);
    }

    private List<FindingDraft> referencePolicyFindings(String ref) {
        List<FindingDraft> findings = new ArrayList<>();
        String lower = ref.toLowerCase(Locale.ROOT);
        if (ref.isBlank()) {
            return findings;
        }
        boolean digestPinned = ref.contains("@sha256:");
        boolean latest = lower.endsWith(":latest") || (!ref.contains(":") && !digestPinned && !Files.exists(Path.of(ref)));
        if (!digestPinned && (latest || !ref.contains(":"))) {
            findings.add(new FindingDraft()
                    .setTitle("Image reference is not digest-pinned")
                    .setDescription("Mutable tags allow supply-chain drift between builds.")
                    .setSeverity(Severity.MEDIUM)
                    .setCategory(FindingCategory.MISCONFIG)
                    .setLocation(ref)
                    .setComplianceTags("CIS-Docker-4.1|CIS-DI-0005")
                    .setRemediation("Pin images as repo@sha256:<digest>.")
                    .setEngineUsed("builtin-container@0.1")
                    .setRawTool("builtin-container")
                    .setFingerprint("container|unpinned|" + ref));
        }
        return findings;
    }

    private List<FindingDraft> inspectWithCli(String cli, String ref) {
        List<FindingDraft> findings = new ArrayList<>();
        ProcessRunner.ProcessOutcome inspect = processRunner.run(
                List.of(cli, "image", "inspect", ref), 60);
        if (!inspect.success()) {
            findings.add(new FindingDraft()
                    .setTitle("Image not available locally for inspection")
                    .setDescription(cli + " inspect failed: " + truncate(inspect.stderr(), 400))
                    .setSeverity(Severity.MEDIUM)
                    .setCategory(FindingCategory.INFO)
                    .setLocation(ref)
                    .setRemediation("Pull the image locally or run Trivy against the registry reference.")
                    .setEngineUsed("builtin-container@0.1")
                    .setRawTool("builtin-container")
                    .setFingerprint("container|missing-local|" + ref));
            return findings;
        }
        try {
            JsonNode arr = mapper.readTree(inspect.stdout());
            JsonNode img = arr.isArray() && !arr.isEmpty() ? arr.get(0) : arr;
            String user = text(img.path("Config"), "User");
            if (user == null || user.isBlank() || "0".equals(user) || "root".equalsIgnoreCase(user)) {
                findings.add(new FindingDraft()
                        .setTitle("Container image runs as root")
                        .setDescription("Image config User is '" + (user == null || user.isBlank() ? "root/default" : user) + "'.")
                        .setSeverity(Severity.HIGH)
                        .setCategory(FindingCategory.MISCONFIG)
                        .setLocation(ref)
                        .setComplianceTags("CIS-Docker-4.1|CIS-DI-0001")
                        .setRemediation("Set USER to a non-root uid in the Dockerfile.")
                        .setEngineUsed("builtin-container@0.1")
                        .setRawTool(cli)
                        .setFingerprint("container|root|" + ref));
            }
            JsonNode env = img.path("Config").path("Env");
            if (env.isArray()) {
                for (JsonNode e : env) {
                    String line = e.asText("");
                    if (looksLikeSecretEnv(line)) {
                        findings.add(new FindingDraft()
                                .setTitle("Secret-like environment variable in image config")
                                .setDescription("Environment variable name suggests a secret. Value not stored.")
                                .setSeverity(Severity.CRITICAL)
                                .setCategory(FindingCategory.SECRET)
                                .setLocation(ref + "#Config.Env")
                                .setRedacted(true)
                                .setRawEvidence(redactEnv(line))
                                .setRemediation("Remove secrets from image ENV; inject at runtime from a secret store.")
                                .setEngineUsed("builtin-container@0.1")
                                .setRawTool(cli)
                                .setFingerprint("container|env-secret|" + ref + "|" + envKey(line)));
                    }
                }
            }
        } catch (Exception ex) {
            findings.add(new FindingDraft()
                    .setTitle("Failed to parse image inspect JSON")
                    .setDescription(ex.getMessage())
                    .setSeverity(Severity.INFO)
                    .setCategory(FindingCategory.INFO)
                    .setLocation(ref)
                    .setEngineUsed("builtin-container@0.1")
                    .setRawTool("builtin-container"));
        }
        return enrichFindings(findings);
    }

    private List<FindingDraft> enrichFindings(List<FindingDraft> findings) {
        if (dockleCatalogSync == null) return findings;
        for (int i = 0; i < findings.size(); i++) {
            findings.set(i, enrichFromDockleCatalog(findings.get(i)));
        }
        return findings;
    }

    /** Wave 123 — append Dockle catalog title/severity hints for CIS-DI / container checks. */
    private FindingDraft enrichFromDockleCatalog(FindingDraft draft) {
        if (dockleCatalogSync == null || draft == null) return draft;
        String checkId = dockleCatalogSync.resolveCheckId(
                draft.getComplianceTags(), draft.getTitle(), draft.getDescription());
        if (checkId == null) return draft;
        try {
            java.util.Map<String, Object> lookup = dockleCatalogSync.lookup(checkId, null);
            if (!Boolean.TRUE.equals(lookup.get("found"))) return draft;
            Object items = lookup.get("items");
            if (!(items instanceof List<?> list) || list.isEmpty() || !(list.get(0) instanceof java.util.Map<?, ?> row)) {
                return draft;
            }
            Object title = row.get("title");
            Object catalogSev = row.get("severity");
            if (title != null && !String.valueOf(title).isBlank()) {
                draft.setDescription(draft.getDescription() + " · Dockle " + checkId + ": " + title);
                String rem = draft.getRemediation();
                draft.setRemediation((rem == null || rem.isBlank() ? "" : rem + " · ")
                        + "Dockle hint: " + title);
            }
            String tags = draft.getComplianceTags();
            if (tags == null || tags.isBlank()) {
                draft.setComplianceTags("DOCKLE|" + checkId);
            } else if (!tags.contains("DOCKLE|")) {
                draft.setComplianceTags(tags + "|DOCKLE|" + checkId
                        + (catalogSev != null && !String.valueOf(catalogSev).isBlank()
                        ? "|SEV=" + catalogSev : ""));
            }
        } catch (Exception ignored) {
        }
        return draft;
    }

    private List<FindingDraft> scanLocalArtifact(Path path) {
        List<FindingDraft> findings = new ArrayList<>();
        try {
            if (Files.isDirectory(path)) {
                Path index = path.resolve("index.json");
                Path manifest = path.resolve("manifest.json");
                if (Files.exists(index) || Files.exists(manifest) || Files.exists(path.resolve("oci-layout"))) {
                    findings.add(new FindingDraft()
                            .setTitle("Local OCI/docker artifact detected")
                            .setDescription("Scanning local image layout at " + path.toAbsolutePath())
                            .setSeverity(Severity.INFO)
                            .setCategory(FindingCategory.INFO)
                            .setLocation(path.toString())
                            .setEngineUsed("builtin-container@0.1")
                            .setRawTool("builtin-container"));
                    findings.addAll(scanLayerFilesForSecretsAndPackages(path));
                } else {
                    // Treat as filesystem root exported from container
                    findings.addAll(scaEngine.scanPath(path));
                    findings.addAll(scanLayerFilesForSecretsAndPackages(path));
                }
            } else if (path.getFileName().toString().endsWith(".tar")) {
                findings.add(new FindingDraft()
                        .setTitle("Image tarball provided")
                        .setDescription("Tar inspection without Trivy is limited; install Trivy for full CVE results. "
                                + "Reference policy checks still applied.")
                        .setSeverity(Severity.MEDIUM)
                        .setCategory(FindingCategory.INFO)
                        .setLocation(path.toString())
                        .setRemediation("Run: trivy image --input " + path)
                        .setEngineUsed("builtin-container@0.1")
                        .setRawTool("builtin-container")
                        .setFingerprint("container|tar-limited|" + path));
            }
        } catch (Exception e) {
            findings.add(new FindingDraft()
                    .setTitle("Local artifact scan failed")
                    .setDescription(e.getMessage())
                    .setSeverity(Severity.INFO)
                    .setCategory(FindingCategory.INFO)
                    .setLocation(path.toString())
                    .setEngineUsed("builtin-container@0.1")
                    .setRawTool("builtin-container"));
        }
        return findings;
    }

    private List<FindingDraft> scanLayerFilesForSecretsAndPackages(Path root) throws Exception {
        List<FindingDraft> findings = new ArrayList<>();
        Set<String> packages = new LinkedHashSet<>();
        final int[] fileCount = {0};
        Files.walk(root, 6)
                .filter(Files::isRegularFile)
                .limit(4000)
                .forEach(file -> {
                    fileCount[0]++;
                    String name = file.getFileName().toString();
                    try {
                        if (name.equals("os-release") || name.endsWith("status") && file.toString().contains("/var/lib/dpkg/")) {
                            return;
                        }
                        if (name.equals("Packages") || name.equals("installed") || name.endsWith(".list")) {
                            for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                                Matcher m = PKG_LINE.matcher(line.trim());
                                if (m.matches()) {
                                    packages.add(m.group(1) + "@" + m.group(2));
                                }
                            }
                        }
                        String lower = name.toLowerCase(Locale.ROOT);
                        if (lower.contains("id_rsa") || lower.endsWith(".pem") || lower.equals(".env")
                                || lower.equals("credentials") || lower.equals("secret.yaml")) {
                            findings.add(new FindingDraft()
                                    .setTitle("Sensitive file present in image filesystem")
                                    .setDescription("File name indicates credentials/material. Content not stored.")
                                    .setSeverity(Severity.CRITICAL)
                                    .setCategory(FindingCategory.SECRET)
                                    .setLocation(root.relativize(file).toString())
                                    .setRedacted(true)
                                    .setRawEvidence("***REDACTED***")
                                    .setRemediation("Remove secrets from image layers; use runtime secret injection.")
                                    .setEngineUsed("builtin-container@0.1")
                                    .setRawTool("builtin-container")
                                    .setFingerprint("container|sensitive-file|" + root.relativize(file)));
                        }
                    } catch (Exception ignored) {
                    }
                });
        if (!packages.isEmpty()) {
            findings.add(new FindingDraft()
                    .setTitle("Enumerated " + packages.size() + " OS/app packages from image filesystem")
                    .setDescription("Package inventory extracted without external CVE matcher. Install Trivy for CVE correlation.")
                    .setSeverity(Severity.INFO)
                    .setCategory(FindingCategory.INFO)
                    .setLocation(root.toString())
                    .setEngineUsed("builtin-container@0.1")
                    .setRawTool("builtin-container")
                    .setRawEvidence(String.join(",", packages.stream().limit(50).toList())));
        }
        return findings;
    }

    private boolean looksLikeSecretEnv(String line) {
        String key = envKey(line).toUpperCase(Locale.ROOT);
        return key.contains("PASSWORD") || key.contains("SECRET") || key.contains("TOKEN")
                || key.contains("API_KEY") || key.contains("PRIVATE_KEY") || key.contains("ACCESS_KEY");
    }

    private String envKey(String line) {
        int idx = line.indexOf('=');
        return idx > 0 ? line.substring(0, idx) : line;
    }

    private String redactEnv(String line) {
        int idx = line.indexOf('=');
        if (idx < 0) {
            return "***REDACTED***";
        }
        return line.substring(0, idx) + "=***REDACTED***";
    }

    private String text(JsonNode node, String field) {
        if (node == null || node.isMissingNode() || !node.has(field) || node.get(field).isNull()) {
            return null;
        }
        return node.get(field).asText();
    }

    private String truncate(String value, int max) {
        if (value == null) {
            return "";
        }
        return value.length() <= max ? value : value.substring(0, max) + "…";
    }
}
