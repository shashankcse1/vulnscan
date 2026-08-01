package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.discovery.RepoDiscoveryService;
import org.springframework.stereotype.Component;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

@Component
public class RepositoryScanner implements VulnerabilityScanner {

    private final RepoDiscoveryService discoveryService;

    public RepositoryScanner(RepoDiscoveryService discoveryService) {
        this.discoveryService = discoveryService;
    }

    @Override
    public ScanTargetType supports() {
        return ScanTargetType.REPOSITORY;
    }

    @Override
    public String name() {
        return "builtin-repo-discovery";
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public ScanResult scan(ScanRequest request) {
        RepoDiscoveryService.DiscoveryReport report = discoveryService.discoverFilesystem(Path.of(request.target()));
        List<FindingDraft> findings = new ArrayList<>();
        findings.add(new FindingDraft()
                .setTitle("Discovered " + report.repositoriesFound() + " repositories")
                .setDescription("Languages=" + report.byLanguage() + " Ecosystems=" + report.byEcosystem()
                        + " Monorepos=" + report.monorepos())
                .setSeverity(Severity.INFO)
                .setCategory(FindingCategory.INFO)
                .setLocation(request.target())
                .setEngineUsed("builtin-repo-discovery@0.1")
                .setRawTool("builtin-repo-discovery")
                .setRawEvidence(report.byLanguage().toString()));
        return ScanResult.of(findings, "builtin-repo-discovery@0.1");
    }
}
