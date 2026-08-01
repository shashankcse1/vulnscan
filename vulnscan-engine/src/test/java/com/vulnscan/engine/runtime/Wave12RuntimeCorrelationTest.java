package com.vulnscan.engine.runtime;

import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrSyncedAssetRepository;
import com.vulnscan.engine.cnapp.AttackPathRankerService;
import com.vulnscan.engine.cnapp.PathToxicComboService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class Wave12RuntimeCorrelationTest {

    @Mock RuntimeIngestService runtimeIngestService;
    @Mock AttackPathRankerService attackPathRankerService;
    @Mock PathToxicComboService pathToxicComboService;
    @Mock EdrSyncedAssetRepository syncedAssetRepository;
    @Mock CloudAssetRepository assetRepository;

    @Test
    void pathJoinsAndMitreHeuristics() {
        when(runtimeIngestService.issueCues(anyInt())).thenReturn(List.of(Map.of(
                "title", "Public compute + Falco alert: api-host",
                "assetId", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "category", "RUNTIME")));
        when(runtimeIngestService.osqueryIssueCues(anyInt())).thenReturn(List.of());
        when(attackPathRankerService.rankedPaths(anyInt(), isNull())).thenReturn(Map.of(
                "paths", List.of(Map.of(
                        "rootAssetId", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                        "score", 80,
                        "path", List.of("api-host", "bucket"),
                        "severity", "HIGH")),
                "count", 1));
        when(pathToxicComboService.evaluateReport(isNull())).thenReturn(Map.of("toxicPaths", List.of()));

        RuntimeCorrelationService svc = new RuntimeCorrelationService(
                runtimeIngestService, attackPathRankerService, pathToxicComboService,
                syncedAssetRepository, assetRepository);
        Map<String, Object> joins = svc.pathJoins(10, null);
        assertTrue(((Number) joins.get("count")).intValue() >= 1);

        Map<String, Object> mitre = RuntimeCorrelationService.mitreForTitle("credential dump on host");
        assertEquals("Credential Access", mitre.get("tactic"));
    }
}
