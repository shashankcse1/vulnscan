package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.config.VulnScanProperties;
import org.springframework.stereotype.Component;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Optional TruffleHog enricher. When {@code verifySecrets=true}, prefers verified findings only.
 */
@Component
public class TruffleHogRunner {

    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;
    private final ObjectMapper mapper = new ObjectMapper();

    public TruffleHogRunner(ProcessRunner processRunner, VulnScanProperties properties) {
        this.processRunner = processRunner;
        this.properties = properties;
    }

    public boolean available() {
        return processRunner.commandExists(properties.getTools().getTrufflehogPath());
    }

    public List<FindingDraft> scan(Path root, boolean onlyVerified) {
        return scan(root, onlyVerified, null);
    }

    /** Wave 111 — optional {@code includeDetectors} maps to {@code --include-detectors}. */
    public List<FindingDraft> scan(Path root, boolean onlyVerified, String includeDetectors) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!available()) return findings;
        String tool = properties.getTools().getTrufflehogPath();
        List<String> cmd = new ArrayList<>();
        cmd.add(tool);
        cmd.add("filesystem");
        cmd.add(root.toAbsolutePath().toString());
        cmd.add("--json");
        if (onlyVerified) {
            cmd.add("--only-verified");
        }
        if (includeDetectors != null && !includeDetectors.isBlank()) {
            cmd.add("--include-detectors");
            cmd.add(includeDetectors.trim());
        }
        ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 300);
        if (out.stdout() == null || out.stdout().isBlank()) return findings;
        for (String line : out.stdout().split("\n")) {
            if (line.isBlank()) continue;
            try {
                JsonNode n = mapper.readTree(line);
                boolean verified = n.path("Verified").asBoolean(false)
                        || n.path("verified").asBoolean(false);
                if (onlyVerified && !verified) continue;
                String detector = n.path("DetectorName").asText(n.path("Detector").asText("trufflehog"));
                String file = n.path("SourceMetadata").path("Data").path("Filesystem").path("file").asText(
                        n.path("SourceMetadata").path("Data").path("Git").path("file").asText(""));
                int lineNo = n.path("SourceMetadata").path("Data").path("Filesystem").path("line").asInt(0);
                String loc = file + (lineNo > 0 ? ":" + lineNo : "");
                findings.add(new FindingDraft()
                        .setTitle((verified ? "Verified secret: " : "Secret candidate: ") + detector)
                        .setDescription(verified
                                ? "TruffleHog verified the credential is live against the provider."
                                : "TruffleHog detected a secret-like string (unverified).")
                        .setSeverity(verified ? Severity.CRITICAL : Severity.HIGH)
                        .setCategory(FindingCategory.SECRET)
                        .setSubCategory(verified ? "VERIFIED" : "HARDCODED")
                        .setLocation(loc)
                        .setRedacted(true)
                        .setRawEvidence("****")
                        .setRemediation(verified
                                ? "Rotate immediately and remove from source; credential confirmed live."
                                : "Rotate if real; enable verifySecrets with TruffleHog for liveness checks.")
                        .setEngineUsed("trufflehog")
                        .setRawTool("trufflehog")
                        .setFingerprint("th|" + detector + "|" + loc + "|" + verified));
            } catch (Exception ignored) {
            }
        }
        return findings;
    }
}
