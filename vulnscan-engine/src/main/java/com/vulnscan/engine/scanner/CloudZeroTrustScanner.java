package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.builtin.BuiltinCloudZeroTrustEngine;
import com.vulnscan.engine.cloud.AwsLiveZeroTrustEngine;
import com.vulnscan.engine.cloud.AzureLiveZeroTrustEngine;
import com.vulnscan.engine.cloud.GcpLiveZeroTrustEngine;
import com.vulnscan.engine.external.ProwlerRunner;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Multi-cloud Zero Trust + CSPM scanner (IaC offline + live AWS/Azure/GCP CLIs + optional Prowler).
 */
@Component
public class CloudZeroTrustScanner implements VulnerabilityScanner {

    private final BuiltinCloudZeroTrustEngine builtin;
    private final AwsLiveZeroTrustEngine awsLive;
    private final AzureLiveZeroTrustEngine azureLive;
    private final GcpLiveZeroTrustEngine gcpLive;
    private final ProwlerRunner prowlerRunner;

    public CloudZeroTrustScanner(BuiltinCloudZeroTrustEngine builtin,
                                 AwsLiveZeroTrustEngine awsLive,
                                 AzureLiveZeroTrustEngine azureLive,
                                 GcpLiveZeroTrustEngine gcpLive,
                                 ProwlerRunner prowlerRunner) {
        this.builtin = builtin;
        this.awsLive = awsLive;
        this.azureLive = azureLive;
        this.gcpLive = gcpLive;
        this.prowlerRunner = prowlerRunner;
    }

    @Override
    public ScanTargetType supports() {
        return ScanTargetType.CLOUD_ZT;
    }

    @Override
    public String name() {
        List<String> parts = new ArrayList<>();
        if (prowlerRunner.available()) parts.add("prowler");
        if (awsLive.available()) parts.add("aws-cli");
        if (azureLive.available()) parts.add("az-cli");
        if (gcpLive.available()) parts.add("gcloud");
        parts.add("builtin-cloud-zt");
        return String.join("+", parts);
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public ScanResult scan(ScanRequest request) {
        List<FindingDraft> findings = new ArrayList<>();
        String target = request.target().trim();
        String provider = request.option("provider", inferProvider(target)).toLowerCase(Locale.ROOT);

        if (isLiveCloudTarget(target, provider)) {
            boolean useProwler = !"false".equalsIgnoreCase(request.option("prowler", "true"));
            if (useProwler && prowlerRunner.available()) {
                String region = isLiveAwsTarget(target, provider)
                        ? request.option("region", parseSuffix(target, "aws", "us-east-1"))
                        : isLiveGcp(target, provider)
                        ? request.option("project", parseSuffix(target, "gcp", ""))
                        : "";
                String prowlerProvider = isLiveAzure(target, provider) ? "azure"
                        : isLiveGcp(target, provider) ? "gcp" : "aws";
                String checks = request.option("prowlerChecks", null);
                if (checks == null || checks.isBlank()) {
                    checks = request.option("checks", null);
                }
                findings.addAll(prowlerRunner.scan(prowlerProvider, region, checks));
            }
            if (isLiveAwsTarget(target, provider)) {
                findings.addAll(awsLive.scan(
                        request.option("region", parseSuffix(target, "aws", "us-east-1")),
                        request.option("profile", "")));
            } else if (isLiveAzure(target, provider)) {
                findings.addAll(azureLive.scan(request.option("subscription", parseSuffix(target, "azure", ""))));
            } else if (isLiveGcp(target, provider)) {
                findings.addAll(gcpLive.scan(request.option("project", parseSuffix(target, "gcp", ""))));
            }
            String iacPath = request.option("iacPath", "");
            if (!iacPath.isBlank() && Files.exists(Path.of(iacPath))) {
                findings.addAll(builtin.analyze(Path.of(iacPath)));
            }
            return ScanResult.of(findings, name() + "@0.3");
        }

        Path path = Path.of(target);
        if (!Files.exists(path)) {
            findings.add(new FindingDraft()
                    .setTitle("CLOUD_ZT target not found")
                    .setDescription("Expected IaC path or live target aws[:region] / azure[:sub] / gcp[:project]")
                    .setSeverity(Severity.HIGH)
                    .setCategory(FindingCategory.INFO)
                    .setEngineUsed("builtin-cloud-zt@0.2")
                    .setRawTool("builtin-cloud-zt"));
            return ScanResult.of(findings, "builtin-cloud-zt@0.2");
        }
        findings.addAll(builtin.analyze(path));
        return ScanResult.of(findings, "builtin-cloud-zt@0.2");
    }

    private boolean isLiveCloudTarget(String target, String provider) {
        return isLiveAwsTarget(target, provider) || isLiveAzure(target, provider) || isLiveGcp(target, provider);
    }

    private boolean isLiveAwsTarget(String target, String provider) {
        String t = target.toLowerCase(Locale.ROOT);
        return "aws".equals(provider) || t.equals("aws") || t.startsWith("aws:") || t.startsWith("aws://");
    }

    private boolean isLiveAzure(String target, String provider) {
        String t = target.toLowerCase(Locale.ROOT);
        return "azure".equals(provider) || t.equals("azure") || t.startsWith("azure:");
    }

    private boolean isLiveGcp(String target, String provider) {
        String t = target.toLowerCase(Locale.ROOT);
        return "gcp".equals(provider) || t.equals("gcp") || t.startsWith("gcp:");
    }

    private String inferProvider(String target) {
        String t = target.toLowerCase(Locale.ROOT);
        if (t.equals("aws") || t.startsWith("aws:") || t.startsWith("aws://")) return "aws";
        if (t.equals("azure") || t.startsWith("azure:")) return "azure";
        if (t.equals("gcp") || t.startsWith("gcp:")) return "gcp";
        return "iac";
    }

    private String parseSuffix(String target, String prefix, String defaultValue) {
        String t = target.trim();
        String p = prefix + ":";
        if (t.toLowerCase(Locale.ROOT).startsWith(p)) {
            String rest = t.substring(p.length()).trim();
            return rest.isBlank() ? defaultValue : rest;
        }
        if (t.toLowerCase(Locale.ROOT).startsWith("aws://")) {
            String rest = t.substring("aws://".length());
            int slash = rest.indexOf('/');
            String first = slash >= 0 ? rest.substring(0, slash) : rest;
            return first.isBlank() ? defaultValue : first;
        }
        return defaultValue;
    }
}
