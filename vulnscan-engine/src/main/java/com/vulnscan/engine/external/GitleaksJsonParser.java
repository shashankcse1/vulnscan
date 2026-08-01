package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.security.SecretRedactor;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

@Component
public class GitleaksJsonParser {

    private final ObjectMapper mapper = new ObjectMapper();

    public List<FindingDraft> parse(String json) {
        List<FindingDraft> findings = new ArrayList<>();
        if (json == null || json.isBlank()) {
            return findings;
        }
        try {
            JsonNode root = mapper.readTree(json);
            if (!root.isArray()) {
                return findings;
            }
            for (JsonNode n : root) {
                String rule = text(n, "RuleID");
                String file = text(n, "File");
                String line = n.has("StartLine") ? n.get("StartLine").asText() : "";
                findings.add(new FindingDraft()
                        .setTitle("Secret detected: " + rule)
                        .setDescription("Gitleaks rule matched. Secret value redacted.")
                        .setSeverity(Severity.CRITICAL)
                        .setCategory(FindingCategory.SECRET)
                        .setLocation(file + (line.isBlank() ? "" : ":" + line))
                        .setRemediation("Rotate the credential and purge from git history.")
                        .setRedacted(true)
                        .setRawEvidence(SecretRedactor.redact(text(n, "Secret")))
                        .setEngineUsed("gitleaks")
                        .setRawTool("gitleaks")
                        .setFingerprint("gitleaks|" + rule + "|" + file + "|" + line));
            }
        } catch (Exception ignored) {
        }
        return findings;
    }

    private String text(JsonNode n, String field) {
        return n.has(field) && !n.get(field).isNull() ? n.get(field).asText("") : "";
    }
}
