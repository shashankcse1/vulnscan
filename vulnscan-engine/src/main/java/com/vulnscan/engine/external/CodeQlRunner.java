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
import java.util.Locale;

/**
 * Optional CodeQL enricher — commercial-depth SAST when {@code codeql} CLI is installed.
 * Runs database create + analyze when a CodeQL pack/query suite is available; otherwise
 * imports existing SARIF from {@code codeql.sarif} / {@code results.sarif} under the target.
 */
@Component
public class CodeQlRunner {

    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;
    private final ObjectMapper mapper = new ObjectMapper();

    public CodeQlRunner(ProcessRunner processRunner, VulnScanProperties properties) {
        this.processRunner = processRunner;
        this.properties = properties;
    }

    public boolean available() {
        return processRunner.commandExists(properties.getTools().getCodeqlPath());
    }

    public List<FindingDraft> scan(Path root) {
        List<FindingDraft> findings = new ArrayList<>();
        // Prefer precomputed SARIF (CI often uploads this)
        for (String name : List.of("codeql.sarif", "results.sarif", ".codeql/results.sarif")) {
            Path sarif = root.resolve(name);
            if (Files.isRegularFile(sarif)) {
                findings.addAll(parseSarif(sarif));
                if (!findings.isEmpty()) return findings;
            }
        }
        if (!available()) return findings;
        String tool = properties.getTools().getCodeqlPath();
        Path db = root.resolve(".vulnscan-codeql-db");
        Path out = root.resolve(".vulnscan-codeql.sarif");
        try {
            Files.createDirectories(db.getParent());
        } catch (Exception ignored) {
        }
        String language = detectLanguage(root);
        ProcessRunner.ProcessOutcome create = processRunner.run(List.of(
                tool, "database", "create", db.toAbsolutePath().toString(),
                "--language=" + language,
                "--source-root=" + root.toAbsolutePath(),
                "--overwrite"
        ), 600);
        if (!create.success() && !Files.exists(db)) {
            return findings;
        }
        String suite = properties.getTools().getCodeqlQuerySuite();
        ProcessRunner.ProcessOutcome analyze = processRunner.run(List.of(
                tool, "database", "analyze", db.toAbsolutePath().toString(),
                suite, "--format=sarif-latest",
                "--output=" + out.toAbsolutePath()
        ), 900);
        if (Files.isRegularFile(out)) {
            findings.addAll(parseSarif(out));
        } else if (analyze.stdout() != null && analyze.stdout().contains("runs")) {
            try {
                Files.writeString(out, analyze.stdout());
                findings.addAll(parseSarif(out));
            } catch (Exception ignored) {
            }
        }
        return findings;
    }

    private String detectLanguage(Path root) {
        if (Files.exists(root.resolve("pom.xml")) || Files.exists(root.resolve("build.gradle"))) return "java";
        if (Files.exists(root.resolve("package.json"))) return "javascript";
        if (Files.exists(root.resolve("go.mod"))) return "go";
        if (Files.exists(root.resolve("requirements.txt")) || Files.exists(root.resolve("pyproject.toml"))) return "python";
        if (Files.exists(root.resolve("Cargo.toml"))) return "rust";
        return "java";
    }

    private List<FindingDraft> parseSarif(Path sarif) {
        List<FindingDraft> findings = new ArrayList<>();
        try {
            JsonNode root = mapper.readTree(Files.readString(sarif));
            for (JsonNode run : root.path("runs")) {
                for (JsonNode result : run.path("results")) {
                    String rule = result.path("ruleId").asText("codeql");
                    String msg = result.path("message").path("text").asText(rule);
                    String level = result.path("level").asText("warning");
                    String file = "";
                    int line = 0;
                    JsonNode loc = result.path("locations");
                    if (loc.isArray() && !loc.isEmpty()) {
                        JsonNode pl = loc.get(0).path("physicalLocation");
                        file = pl.path("artifactLocation").path("uri").asText("");
                        line = pl.path("region").path("startLine").asInt(0);
                    }
                    findings.add(new FindingDraft()
                            .setTitle("CodeQL: " + rule)
                            .setDescription(msg)
                            .setSeverity(mapLevel(level))
                            .setCategory(FindingCategory.SAST)
                            .setSubCategory(rule)
                            .setLocation(file + (line > 0 ? ":" + line : ""))
                            .setRemediation("Review CodeQL rule " + rule + " and apply the recommended secure pattern.")
                            .setEngineUsed("codeql")
                            .setRawTool("codeql")
                            .setFingerprint("codeql|" + rule + "|" + file + "|" + line));
                }
            }
        } catch (Exception ignored) {
        }
        return findings;
    }

    private Severity mapLevel(String level) {
        return switch (level.toLowerCase(Locale.ROOT)) {
            case "error" -> Severity.CRITICAL;
            case "warning" -> Severity.HIGH;
            case "note", "none" -> Severity.LOW;
            default -> Severity.MEDIUM;
        };
    }
}
