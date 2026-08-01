package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.config.VulnScanProperties;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

@Component
public class OsvScannerRunner {

    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;
    private final ObjectMapper mapper = new ObjectMapper();

    public OsvScannerRunner(ProcessRunner processRunner, VulnScanProperties properties) {
        this.processRunner = processRunner;
        this.properties = properties;
    }

    public boolean available() {
        return processRunner.commandExists(properties.getTools().getOsvScannerPath());
    }

    public List<FindingDraft> scan(Path root) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!available()) return findings;
        try {
            Path outFile = Files.createTempFile("osv-" + UUID.randomUUID(), ".json");
            String tool = properties.getTools().getOsvScannerPath();
            ProcessRunner.ProcessOutcome out = processRunner.run(List.of(
                    tool, "--recursive", "--format", "json", "--output", outFile.toString(),
                    root.toAbsolutePath().toString()
            ), 300);
            if (!Files.exists(outFile)) return findings;
            String json = Files.readString(outFile);
            Files.deleteIfExists(outFile);
            if (json.isBlank()) return findings;
            JsonNode rootNode = mapper.readTree(json);
            JsonNode results = rootNode.path("results");
            if (!results.isArray()) return findings;
            for (JsonNode result : results) {
                for (JsonNode pkg : result.path("packages")) {
                    String pkgName = pkg.path("package").path("name").asText();
                    String version = pkg.path("package").path("version").asText();
                    for (JsonNode v : pkg.path("vulnerabilities")) {
                        String id = v.path("id").asText();
                        String summary = v.path("summary").asText(id);
                        findings.add(new FindingDraft()
                                .setTitle(id + " in " + pkgName)
                                .setDescription(summary)
                                .setSeverity(Severity.HIGH)
                                .setCategory(FindingCategory.SCA)
                                .setCveId(id.startsWith("CVE-") ? id : null)
                                .setPackageName(pkgName)
                                .setPackageVersion(version)
                                .setLocation(pkgName + "@" + version)
                                .setRemediation("Upgrade per OSV advisory " + id)
                                .setEngineUsed("osv-scanner")
                                .setRawTool("osv-scanner")
                                .setFingerprint("osv-scanner|" + id + "|" + pkgName + "|" + version));
                    }
                }
            }
            // unused variable silence
            if (!out.success() && findings.isEmpty()) {
                return findings;
            }
        } catch (Exception ignored) {
        }
        return findings;
    }
}
