package com.vulnscan.engine.scanner;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.external.ProcessRunner;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

@Component
public class RegistryScanner implements VulnerabilityScanner {

    private final ProcessRunner processRunner;
    private final ContainerScanner containerScanner;

    public RegistryScanner(ProcessRunner processRunner, @Lazy ContainerScanner containerScanner) {
        this.processRunner = processRunner;
        this.containerScanner = containerScanner;
    }

    @Override
    public ScanTargetType supports() {
        return ScanTargetType.REGISTRY;
    }

    @Override
    public String name() {
        return processRunner.commandExists("crane") ? "crane+trivy" : "builtin-registry";
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public ScanResult scan(ScanRequest request) {
        List<FindingDraft> findings = new ArrayList<>();
        String repo = request.target().trim();

        if (repo.contains("@sha256:")) {
            findings.addAll(containerScanner.scan(new ScanRequest(request.scanId(), repo, request.options())).findings());
            return ScanResult.of(findings, name());
        }

        List<String> tags = new ArrayList<>();
        String tagsOpt = request.option("tags", "");
        if (!tagsOpt.isBlank()) {
            Arrays.stream(tagsOpt.split(",")).map(String::trim).filter(s -> !s.isEmpty()).forEach(tags::add);
        } else if (processRunner.commandExists("crane")) {
            ProcessRunner.ProcessOutcome out = processRunner.run(List.of("crane", "ls", stripTag(repo)), 60);
            if (out.success()) {
                Arrays.stream(out.stdout().split("\\R")).map(String::trim).filter(s -> !s.isEmpty())
                        .limit(10).forEach(tags::add);
            }
        }
        if (tags.isEmpty()) {
            tags.add(extractTagOrLatest(repo));
            findings.add(new FindingDraft()
                    .setTitle("Registry tag listing unavailable — using " + tags.get(0))
                    .setDescription("Install crane for tag enumeration, or pass options.tags=a,b")
                    .setSeverity(Severity.INFO)
                    .setCategory(FindingCategory.INFO)
                    .setLocation(repo)
                    .setEngineUsed("builtin-registry@0.1")
                    .setRawTool("builtin-registry"));
        }

        String base = stripTag(repo);
        for (String tag : tags) {
            String image = base + ":" + tag.trim();
            ScanResult nested = containerScanner.scan(new ScanRequest(request.scanId(), image, request.options()));
            findings.addAll(nested.findings());
        }
        return ScanResult.of(findings, name());
    }

    private static String stripTag(String repo) {
        int slash = repo.lastIndexOf('/');
        int colon = repo.lastIndexOf(':');
        if (colon > slash) {
            return repo.substring(0, colon);
        }
        return repo.replaceAll("/$", "");
    }

    private static String extractTagOrLatest(String repo) {
        int slash = repo.lastIndexOf('/');
        int colon = repo.lastIndexOf(':');
        if (colon > slash) {
            return repo.substring(colon + 1);
        }
        return "latest";
    }
}
