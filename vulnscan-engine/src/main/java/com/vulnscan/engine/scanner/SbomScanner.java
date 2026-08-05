package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.builtin.BuiltinScaEngine;
import com.vulnscan.engine.external.SyftRunner;
import com.vulnscan.engine.osv.OsvClient;
import com.vulnscan.engine.sbom.CycloneDxGenerator;
import org.springframework.stereotype.Component;

import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Component
public class SbomScanner implements VulnerabilityScanner {

    private final CycloneDxGenerator generator;
    private final SbomRepository sbomRepository;
    private final BuiltinScaEngine scaEngine;
    private final OsvClient osvClient;
    private final SyftRunner syftRunner;

    public SbomScanner(CycloneDxGenerator generator, SbomRepository sbomRepository,
                       BuiltinScaEngine scaEngine, OsvClient osvClient, SyftRunner syftRunner) {
        this.generator = generator;
        this.sbomRepository = sbomRepository;
        this.scaEngine = scaEngine;
        this.osvClient = osvClient;
        this.syftRunner = syftRunner;
    }

    @Override
    public ScanTargetType supports() { return ScanTargetType.SBOM; }

    @Override
    public String name() { return syftRunner.available() ? "syft" : "builtin-sbom"; }

    @Override
    public boolean isAvailable() { return true; }

    @Override
    public ScanResult scan(ScanRequest request) {
        List<FindingDraft> findings = new ArrayList<>();
        String engine = "builtin-sbom@0.1";
        try {
            Path root = Path.of(request.target());
            String sourceName = null;
            if (request.options() != null) {
                sourceName = request.options().get("syftName");
                if (sourceName == null || sourceName.isBlank()) {
                    sourceName = request.options().get("sourceName");
                }
            }
            String bom = syftRunner.generateCycloneDx(root, sourceName).orElse(null);
            if (bom != null) {
                engine = "syft";
            } else {
                bom = generator.generateFromPath(root);
            }
            SbomEntity entity = new SbomEntity();
            entity.setId(UUID.randomUUID());
            entity.setScanJobId(request.scanId());
            entity.setTarget(root.toAbsolutePath().toString());
            entity.setFormat("CycloneDX");
            entity.setContent(bom);
            String digest = request.options() != null ? request.options().get("imageDigest") : null;
            if (digest == null || digest.isBlank()) {
                digest = extractDigest(bom);
            }
            entity.setImageDigest(digest);
            entity.setCreatedAt(Instant.now());
            sbomRepository.save(entity);

            Map<String, String> comps = generator.extractComponents(bom);
            findings.add(new FindingDraft()
                    .setTitle("SBOM generated (" + comps.size() + " components)")
                    .setDescription("CycloneDX SBOM stored id=" + entity.getId() + " via " + engine)
                    .setSeverity(Severity.INFO)
                    .setCategory(FindingCategory.INFO)
                    .setLocation(request.target())
                    .setEngineUsed(engine)
                    .setRawTool(engine.startsWith("syft") ? "syft" : "builtin-sbom")
                    .setRawEvidence(entity.getId().toString()));

            findings.addAll(scaEngine.scanPath(root));
            findings.addAll(osvClient.queryComponents(comps));
        } catch (Exception e) {
            findings.add(new FindingDraft()
                    .setTitle("SBOM generation failed")
                    .setDescription(e.getMessage())
                    .setSeverity(Severity.HIGH)
                    .setCategory(FindingCategory.INFO)
                    .setEngineUsed("builtin-sbom@0.1")
                    .setRawTool("builtin-sbom"));
        }
        return ScanResult.of(findings, engine);
    }

    private static String extractDigest(String bom) {
        if (bom == null) return null;
        int i = bom.toLowerCase().indexOf("sha256:");
        if (i < 0) return null;
        int end = Math.min(bom.length(), i + 7 + 64);
        String d = bom.substring(i, end).replaceAll("[^a-fA-F0-9:]", "");
        return d.length() >= 20 ? d : null;
    }
}
