package com.vulnscan.engine.external;

import com.vulnscan.engine.config.VulnScanProperties;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

/**
 * Open-source SBOM generation via Syft (CycloneDX) — falls back to builtin CycloneDxGenerator.
 */
@Component
public class SyftRunner {

    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;

    public SyftRunner(ProcessRunner processRunner, VulnScanProperties properties) {
        this.processRunner = processRunner;
        this.properties = properties;
    }

    public boolean available() {
        return processRunner.commandExists(properties.getTools().getSyftPath());
    }

    public Optional<String> generateCycloneDx(Path root) {
        return generateCycloneDx(root, null);
    }

    /** Wave 112 — optional {@code sourceName} maps to Syft {@code --source-name}. */
    public Optional<String> generateCycloneDx(Path root, String sourceName) {
        if (!available() || root == null || !Files.exists(root)) return Optional.empty();
        String tool = properties.getTools().getSyftPath();
        String target = Files.isDirectory(root)
                ? "dir:" + root.toAbsolutePath()
                : root.toAbsolutePath().toString();
        java.util.ArrayList<String> cmd = new java.util.ArrayList<>();
        cmd.add(tool);
        cmd.add(target);
        cmd.add("-o");
        cmd.add("cyclonedx-json");
        if (sourceName != null && !sourceName.isBlank()) {
            cmd.add("--source-name");
            cmd.add(sourceName.trim());
        }
        ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 240);
        if (out.stdout() == null || out.stdout().isBlank()) return Optional.empty();
        String bom = out.stdout().trim();
        if (!(bom.startsWith("{") || bom.startsWith("["))) return Optional.empty();
        return Optional.of(bom);
    }
}
