package com.vulnscan.engine.builtin;

import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.external.ProcessRunner;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class BuiltinAgentGapEngineTest {

    private final BuiltinAgentGapEngine engine = new BuiltinAgentGapEngine();

    @TempDir
    Path dir;

    @Test
    void skipsBaselineOnPlainSourceTree() throws Exception {
        Files.writeString(dir.resolve("Main.java"), "class Main {}");
        List<FindingDraft> findings = engine.analyze(dir.toString(), dir, false);
        assertTrue(findings.stream().anyMatch(f -> "AGENT_SKIPPED".equals(f.getSubCategory())));
        assertTrue(findings.stream().noneMatch(f -> "AGENT_MISSING".equals(f.getSubCategory())));
    }

    @Test
    void reportsMissingOnK8sInventory() throws Exception {
        Files.writeString(dir.resolve("deploy.yaml"), """
                apiVersion: apps/v1
                kind: Deployment
                metadata:
                  name: app
                spec:
                  replicas: 1
                """);
        List<FindingDraft> findings = engine.analyze(dir.toString(), dir, false);
        assertTrue(findings.stream().anyMatch(f -> "AGENT_MISSING".equals(f.getSubCategory())));
    }

    @Test
    void requireBaselineForcesGaps() throws Exception {
        Files.writeString(dir.resolve("readme.txt"), "no k8s here");
        List<FindingDraft> findings = engine.analyze(dir.toString(), dir, true);
        assertTrue(findings.stream().anyMatch(f -> f.getTitle().contains("Falco")));
    }

    @Test
    void liveClusterReportsMissingFalco() {
        ProcessRunner pr = mock(ProcessRunner.class);
        when(pr.commandExists("kubectl")).thenReturn(true);
        when(pr.run(anyList(), anyLong())).thenReturn(new ProcessRunner.ProcessOutcome(
                0, "{\"items\":[{\"metadata\":{\"name\":\"nginx\"}}]}", "", false));
        List<FindingDraft> findings = engine.analyzeLiveCluster("current", pr);
        assertTrue(findings.stream().anyMatch(f ->
                "AGENT_MISSING".equals(f.getSubCategory()) && f.getTitle().contains("Falco")));
    }
}
