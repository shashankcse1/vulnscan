package com.vulnscan.engine.builtin;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.policy.RulePackService;
import org.junit.jupiter.api.Test;
import static org.mockito.Mockito.mock;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

class BuiltinIacEngineTest {

    @TempDir
    Path dir;

    @Test
    void detectsPrivilegedPod() throws Exception {
        Files.writeString(dir.resolve("pod.yaml"), """
                apiVersion: v1
                kind: Pod
                spec:
                  containers:
                    - name: x
                      securityContext:
                        privileged: true
                """);
        List<FindingDraft> findings = new BuiltinIacEngine(mock(RulePackService.class)).scanPath(dir);
        assertTrue(findings.stream().anyMatch(f ->
                f.getCategory() == FindingCategory.MISCONFIG
                        || f.getTitle().toLowerCase().contains("privileged")));
    }
}
