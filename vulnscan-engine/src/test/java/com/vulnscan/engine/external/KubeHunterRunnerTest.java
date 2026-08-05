package com.vulnscan.engine.external;

import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.config.VulnScanProperties;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

class KubeHunterRunnerTest {

    @Test
    void parseJsonMapsVulnerabilities() {
        KubeHunterCatalogSyncService catalog = mock(KubeHunterCatalogSyncService.class);
        org.mockito.Mockito.when(catalog.lookup(org.mockito.ArgumentMatchers.anyString(),
                        org.mockito.ArgumentMatchers.any()))
                .thenReturn(java.util.Map.of("found", false));
        KubeHunterRunner runner = new KubeHunterRunner(mock(ProcessRunner.class), new VulnScanProperties(), catalog);
        String json = """
                {"vulnerabilities":[
                  {"vid":"KHV005","description":"Anonymous Authentication","severity":"high","category":"Info"}
                ]}
                """;
        List<FindingDraft> findings = runner.parseJson(json);
        assertEquals(1, findings.size());
        assertTrue(findings.get(0).getTitle().contains("KHV005"));
        assertEquals("K8S_KUBE_HUNTER", findings.get(0).getSubCategory());
    }
}
