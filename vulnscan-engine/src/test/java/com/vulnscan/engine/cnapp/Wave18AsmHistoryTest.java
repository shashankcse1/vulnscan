package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.AsmExposureSnapshotEntity;
import com.vulnscan.core.repository.AsmExposureSnapshotRepository;
import com.vulnscan.engine.config.VulnScanProperties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class Wave18AsmHistoryTest {

    @Mock AsmDepthService asmDepthService;
    @Mock AsmExposureSnapshotRepository snapshotRepository;

    private AsmHistoryService svc() {
        return new AsmHistoryService(asmDepthService, snapshotRepository, new VulnScanProperties());
    }

    @Test
    void capturePersistsRankedSurfaces() {
        UUID assetId = UUID.randomUUID();
        when(asmDepthService.ranked(anyInt(), isNull())).thenReturn(Map.of(
                "surfaces", List.of(Map.of(
                        "assetId", assetId.toString(),
                        "name", "web",
                        "type", "ec2",
                        "provider", "aws",
                        "public", true,
                        "riskScore", 80,
                        "openPorts", List.of("opens:tcp/443")))));

        Map<String, Object> out = svc().capture(null);
        assertEquals(1, out.get("rows"));
        verify(snapshotRepository, atLeastOnce()).save(any());
    }

    @Test
    void historyDeltaAppearedDisappeared() {
        UUID batchNew = UUID.randomUUID();
        UUID batchOld = UUID.randomUUID();
        UUID a1 = UUID.randomUUID();
        UUID a2 = UUID.randomUUID();
        Instant t1 = Instant.now();
        Instant t0 = t1.minusSeconds(3600);

        AsmExposureSnapshotEntity n1 = snap(batchNew, a1, "new-pub", t1, true, "[]");
        AsmExposureSnapshotEntity o1 = snap(batchOld, a2, "old-pub", t0, true, "[]");
        when(snapshotRepository.findByCapturedAtAfterOrderByCapturedAtDesc(any()))
                .thenReturn(List.of(n1, o1));

        Map<String, Object> hist = svc().history(14, 40, null);
        assertEquals(1, hist.get("appearedCount"));
        assertEquals(1, hist.get("disappearedCount"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> appeared = (List<Map<String, Object>>) hist.get("appeared");
        assertEquals("new-pub", appeared.get(0).get("name"));
    }

    @Test
    void historyDetectsPortChanged() {
        UUID batchNew = UUID.randomUUID();
        UUID batchOld = UUID.randomUUID();
        UUID asset = UUID.randomUUID();
        Instant t1 = Instant.now();
        Instant t0 = t1.minusSeconds(3600);

        AsmExposureSnapshotEntity n1 = snap(batchNew, asset, "web", t1, true,
                "[\"opens:tcp/443\",\"opens:tcp/22\"]");
        AsmExposureSnapshotEntity o1 = snap(batchOld, asset, "web", t0, true,
                "[\"opens:tcp/443\"]");
        when(snapshotRepository.findByCapturedAtAfterOrderByCapturedAtDesc(any()))
                .thenReturn(List.of(n1, o1));

        Map<String, Object> hist = svc().history(30, 40, null);
        assertEquals(0, hist.get("appearedCount"));
        assertEquals(0, hist.get("disappearedCount"));
        assertEquals(1, hist.get("changedCount"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> changed = (List<Map<String, Object>>) hist.get("changed");
        assertEquals("CHANGED", changed.get(0).get("kind"));
        @SuppressWarnings("unchecked")
        List<String> added = (List<String>) changed.get(0).get("portsAdded");
        assertTrue(added.contains("opens:tcp/22"));
    }

    @Test
    void timelineSeriesAndPrune() {
        UUID b1 = UUID.randomUUID();
        UUID b2 = UUID.randomUUID();
        Instant t1 = Instant.now();
        Instant t0 = t1.minusSeconds(7200);
        AsmExposureSnapshotEntity r1 = snap(b1, UUID.randomUUID(), "a", t1, true, "[]");
        r1.setRiskScore(80);
        AsmExposureSnapshotEntity r0 = snap(b2, UUID.randomUUID(), "b", t0, true, "[]");
        r0.setRiskScore(40);
        when(snapshotRepository.findByCapturedAtAfterOrderByCapturedAtDesc(any()))
                .thenReturn(List.of(r1, r0));
        when(snapshotRepository.deleteByCapturedAtBefore(any())).thenReturn(3L);

        Map<String, Object> tl = svc().timeline(90, null);
        assertEquals(2, tl.get("batchCount"));
        @SuppressWarnings("unchecked")
        Map<String, Number> pub = (Map<String, Number>) tl.get("publicCountByBatch");
        assertEquals(2, pub.size());

        Map<String, Object> pruned = svc().prune(30);
        assertEquals(3L, pruned.get("deleted"));
        assertEquals(30, pruned.get("retentionDays"));
    }

    @Test
    void historyWindowAllowsUpTo365() {
        when(snapshotRepository.findByCapturedAtAfterOrderByCapturedAtDesc(any()))
                .thenReturn(List.of());
        Map<String, Object> hist = svc().history(400, 10, null);
        assertEquals(365, hist.get("windowDays"));
    }

    private static AsmExposureSnapshotEntity snap(UUID batch, UUID asset, String name, Instant at,
                                                  boolean pub, String portsJson) {
        AsmExposureSnapshotEntity e = new AsmExposureSnapshotEntity();
        e.setId(UUID.randomUUID());
        e.setBatchId(batch);
        e.setAssetId(asset);
        e.setAssetName(name);
        e.setAssetType("ec2");
        e.setProvider("aws");
        e.setPublicExposure(pub);
        e.setRiskScore(70);
        e.setCapturedAt(at);
        e.setOpenPortsJson(portsJson);
        return e;
    }
}
