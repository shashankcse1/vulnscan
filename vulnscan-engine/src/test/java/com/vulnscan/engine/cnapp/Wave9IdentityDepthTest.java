package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.engine.ciem.CiemEntitlementService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class Wave9IdentityDepthTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @Mock CiemEntitlementService ciemEntitlementService;

    @Test
    void sodAndStandingAndCsvAndTrustPaths() {
        CloudAssetEntity admin = new CloudAssetEntity();
        admin.setId(UUID.randomUUID());
        admin.setName("finance-admin");
        admin.setProvider("aws");
        admin.setAssetType("iam-role");
        admin.setAccountId("111");
        admin.setTagsJson("[\"finance\",\"platform-admin\"]");
        admin.setMetadataJson("{\"unused\":true,\"lastUsed\":null}");

        CloudAssetEntity jit = new CloudAssetEntity();
        jit.setId(UUID.randomUUID());
        jit.setName("break-glass-admin");
        jit.setProvider("aws");
        jit.setAssetType("iam-role");
        jit.setAccountId("111");
        jit.setTagsJson("[\"jit\"]");
        jit.setMetadataJson("{\"temporary\":true}");

        CloudAssetEntity bucket = new CloudAssetEntity();
        bucket.setId(UUID.randomUUID());
        bucket.setName("secrets-bucket");
        bucket.setProvider("aws");
        bucket.setAssetType("s3");
        bucket.setAccountId("222");

        CloudAssetEdgeEntity edge = new CloudAssetEdgeEntity();
        edge.setId(UUID.randomUUID());
        edge.setFromAssetId(admin.getId());
        edge.setToAssetId(bucket.getId());
        edge.setRelation("assumes");

        when(assetRepository.findAll()).thenReturn(List.of(admin, jit, bucket));
        when(edgeRepository.findAll()).thenReturn(List.of(edge));
        when(ciemEntitlementService.listIdentityAssets(any())).thenReturn(List.of(admin, jit));
        when(ciemEntitlementService.entitlementsFor(any())).thenAnswer(inv -> {
            CloudAssetEntity a = inv.getArgument(0);
            return Map.of("adminEquivalent", true, "name", a.getName());
        });

        IdentityDepthService svc = new IdentityDepthService(assetRepository, edgeRepository, ciemEntitlementService);

        Map<String, Object> sod = svc.sodConflicts(10, null);
        assertTrue(((Number) sod.get("count")).intValue() >= 1);

        Map<String, Object> standing = svc.standingVsJit(10, null);
        assertTrue(((Number) standing.get("standingCount")).intValue() >= 1);
        assertTrue(((Number) standing.get("jitCount")).intValue() >= 1);

        Map<String, Object> csv = svc.accessReviewExport(null);
        assertTrue(String.valueOf(csv.get("csv")).contains("principal,provider"));
        assertEquals(2, csv.get("count"));

        Map<String, Object> trusts = svc.trustPathViz(10, null);
        assertTrue(((Number) trusts.get("count")).intValue() >= 1);

        assertTrue(svc.issueCues(10, null).size() >= 1);
    }
}
