package com.vulnscan.engine.builtin;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.policy.RulePackService;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;

@Component
public class BuiltinIacEngine {

    private final RulePackService rulePackService;

    public BuiltinIacEngine(RulePackService rulePackService) {
        this.rulePackService = rulePackService;
    }

    public List<FindingDraft> scanPath(Path root) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!Files.exists(root)) {
            return findings;
        }
        try (Stream<Path> walk = Files.walk(root)) {
            walk.filter(Files::isRegularFile)
                    .filter(p -> {
                        String n = p.getFileName().toString().toLowerCase();
                        return n.endsWith(".yaml") || n.endsWith(".yml") || n.endsWith(".tf") || n.endsWith(".json");
                    })
                    .limit(2000)
                    .forEach(path -> findings.addAll(scanFile(root, path)));
        } catch (Exception e) {
            findings.add(info("IaC scan incomplete: " + e.getMessage()));
        }
        return findings;
    }

    private List<FindingDraft> scanFile(Path root, Path path) {
        List<FindingDraft> findings = new ArrayList<>();
        try {
            String content = Files.readString(path);
            String rel = root.relativize(path).toString();
            if (content.contains("privileged: true")) {
                findings.add(finding("Privileged container", Severity.CRITICAL, rel,
                        "CIS-5.2.1", "Set privileged: false"));
            }
            if (content.contains("hostNetwork: true")) {
                findings.add(finding("hostNetwork enabled", Severity.HIGH, rel,
                        "CIS-5.2.4", "Disable hostNetwork"));
            }
            if (content.matches("(?s).*allowPrivilegeEscalation\\s*:\\s*true.*")) {
                findings.add(finding("Privilege escalation allowed", Severity.HIGH, rel,
                        "CIS-5.2.5", "Set allowPrivilegeEscalation: false"));
            }
            if (content.contains("0.0.0.0/0") || content.contains("cidr_blocks = [\"0.0.0.0/0\"]")) {
                findings.add(finding("Open to world (0.0.0.0/0)", Severity.HIGH, rel,
                        "CIS-NET-1", "Restrict CIDR to trusted ranges"));
            }
            if (content.contains("aws_s3_bucket") && content.contains("acl") && content.contains("public-read")) {
                findings.add(finding("Public S3 ACL", Severity.CRITICAL, rel,
                        "CIS-S3-2", "Use private ACL / block public access"));
            }
            List<RulePackService.ExecutableRule> pack = rulePackService.executableRules("iac");
            if (pack != null) {
                for (RulePackService.ExecutableRule er : pack) {
                    for (Pattern p : er.patterns()) {
                        if (p.matcher(content).find()) {
                            findings.add(finding(er.id(), er.severity(), rel, "RULEPACK",
                                    er.remediation() == null || er.remediation().isBlank()
                                            ? er.message() : er.remediation()));
                            break;
                        }
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return findings;
    }

    private FindingDraft finding(String title, Severity severity, String location, String tag, String remediation) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription("IaC misconfiguration detected by builtin rules + rule packs.")
                .setSeverity(severity)
                .setCategory(FindingCategory.MISCONFIG)
                .setLocation(location)
                .setComplianceTags(tag)
                .setRemediation(remediation)
                .setEngineUsed("builtin-iac@0.2")
                .setRawTool("builtin-iac")
                .setFingerprint("iac|" + title + "|" + location);
    }

    private FindingDraft info(String message) {
        return new FindingDraft()
                .setTitle(message)
                .setSeverity(Severity.INFO)
                .setCategory(FindingCategory.INFO)
                .setEngineUsed("builtin-iac@0.2")
                .setRawTool("builtin-iac");
    }
}
