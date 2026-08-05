package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.config.VulnScanProperties;
import com.vulnscan.engine.external.ProcessRunner;
import com.vulnscan.engine.supplychain.AttestationCueParser;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

@Component
public class ProvenanceScanner implements VulnerabilityScanner {

    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;

    public ProvenanceScanner(ProcessRunner processRunner, VulnScanProperties properties) {
        this.processRunner = processRunner;
        this.properties = properties;
    }

    @Override
    public ScanTargetType supports() { return ScanTargetType.PROVENANCE; }

    @Override
    public String name() {
        return processRunner.commandExists(properties.getTools().getCosignPath()) ? "cosign" : "builtin-provenance";
    }

    @Override
    public boolean isAvailable() { return true; }

    @Override
    public ScanResult scan(ScanRequest request) {
        List<FindingDraft> findings = new ArrayList<>();
        String image = request.target();
        String cosign = properties.getTools().getCosignPath();

        if (processRunner.commandExists(cosign)) {
            List<String> verifyCmd = new ArrayList<>();
            verifyCmd.add(cosign);
            verifyCmd.add("verify");
            verifyCmd.add("--output");
            verifyCmd.add("text");
            // Wave 115 — honor catalog-synced trust cues
            String keyPath = request.option("cosignKey", null);
            if (keyPath == null || keyPath.isBlank()) {
                keyPath = request.option("key", null);
            }
            if (keyPath != null && !keyPath.isBlank()) {
                verifyCmd.add("--key");
                verifyCmd.add(keyPath.trim());
            }
            String identity = request.option("cosignIdentity", null);
            if (identity == null || identity.isBlank()) {
                identity = request.option("certificateIdentity", null);
            }
            if (identity != null && !identity.isBlank()) {
                verifyCmd.add("--certificate-identity");
                verifyCmd.add(identity.trim());
            }
            String issuer = request.option("cosignIssuer", null);
            if (issuer == null || issuer.isBlank()) {
                issuer = request.option("certificateOidcIssuer", null);
            }
            if (issuer != null && !issuer.isBlank()) {
                verifyCmd.add("--certificate-oidc-issuer");
                verifyCmd.add(issuer.trim());
            }
            verifyCmd.add(image);
            ProcessRunner.ProcessOutcome out = processRunner.run(verifyCmd, 90);
            if (out.success()) {
                findings.add(new FindingDraft()
                        .setTitle("Image signature verified")
                        .setDescription("cosign verify succeeded for " + image)
                        .setSeverity(Severity.INFO)
                        .setCategory(FindingCategory.PROVENANCE)
                        .setLocation(image)
                        .setEngineUsed("cosign")
                        .setRawTool("cosign")
                        .setFingerprint("prov|ok|" + image));
            } else {
                findings.add(new FindingDraft()
                        .setTitle("Image signature verification failed or missing")
                        .setDescription(truncate(out.stderr().isBlank() ? out.stdout() : out.stderr(), 400))
                        .setSeverity(Severity.CRITICAL)
                        .setCategory(FindingCategory.PROVENANCE)
                        .setSubCategory("UNSIGNED_OR_INVALID")
                        .setLocation(image)
                        .setRemediation("Sign images with cosign/Sigstore and enforce verify in deploy gates.")
                        .setEngineUsed("cosign")
                        .setRawTool("cosign")
                        .setFingerprint("prov|fail|" + image));
            }
            addSlsaCue(findings, image, request, cosign);
            return ScanResult.of(findings, "cosign");
        }

        boolean digestPinned = image.contains("@sha256:");
        findings.add(new FindingDraft()
                .setTitle(digestPinned ? "Digest-pinned image (signature not verified — cosign missing)"
                        : "Unsigned / unverified image reference")
                .setDescription("cosign not installed; builtin provenance can only check digest pinning.")
                .setSeverity(digestPinned ? Severity.MEDIUM : Severity.HIGH)
                .setCategory(FindingCategory.PROVENANCE)
                .setSubCategory(digestPinned ? "DIGEST_ONLY" : "UNSIGNED")
                .setLocation(image)
                .setRemediation("Install cosign and require signature verification in CI/CD.")
                .setEngineUsed("builtin-provenance@0.1")
                .setRawTool("builtin-provenance")
                .setFingerprint("prov|builtin|" + image));
        addSlsaCue(findings, image, request, null);
        return ScanResult.of(findings, "builtin-provenance@0.1");
    }

    /** Wave 42 — SLSA / in-toto attestation cue (options.attestationJson or cosign download). */
    private void addSlsaCue(List<FindingDraft> findings, String image, ScanRequest request, String cosign) {
        String attestationJson = null;
        Map<String, String> opts = request.options();
        if (opts != null && opts.get("attestationJson") != null && !opts.get("attestationJson").isBlank()) {
            attestationJson = opts.get("attestationJson");
        } else if (cosign != null && processRunner.commandExists(cosign)) {
            ProcessRunner.ProcessOutcome att = processRunner.run(
                    List.of(cosign, "download", "attestation", image), 60);
            if (att.success() && att.stdout() != null && !att.stdout().isBlank()) {
                attestationJson = att.stdout();
            }
        }
        Map<String, Object> cue = AttestationCueParser.parse(attestationJson);
        boolean slsa = Boolean.TRUE.equals(cue.get("slsa"));
        boolean present = Boolean.TRUE.equals(cue.get("present"));
        if (slsa || present) {
            findings.add(new FindingDraft()
                    .setTitle(slsa ? "SLSA attestation present" : "Attestation envelope present")
                    .setDescription("predicateType=" + cue.get("predicateType")
                            + " builderId=" + cue.get("builderId")
                            + " buildType=" + cue.get("buildType"))
                    .setSeverity(Severity.INFO)
                    .setCategory(FindingCategory.PROVENANCE)
                    .setSubCategory("SLSA_ATTESTATION_PRESENT")
                    .setLocation(image)
                    .setEngineUsed(cosign != null ? "cosign" : "builtin-provenance@0.1")
                    .setRawTool("attestation-cue")
                    .setFingerprint("prov|slsa|ok|" + image));
        } else {
            findings.add(new FindingDraft()
                    .setTitle("SLSA attestation missing")
                    .setDescription("No SLSA/in-toto attestation cue for " + image
                            + " (pass options.attestationJson or install cosign).")
                    .setSeverity(Severity.MEDIUM)
                    .setCategory(FindingCategory.PROVENANCE)
                    .setSubCategory("SLSA_ATTESTATION_MISSING")
                    .setLocation(image)
                    .setRemediation("Generate SLSA provenance attestations and attach via cosign attest.")
                    .setEngineUsed(cosign != null ? "cosign" : "builtin-provenance@0.1")
                    .setRawTool("attestation-cue")
                    .setFingerprint("prov|slsa|missing|" + image));
        }
    }

    private String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max) + "…";
    }
}
