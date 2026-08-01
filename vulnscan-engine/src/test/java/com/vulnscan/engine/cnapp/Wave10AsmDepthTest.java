package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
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
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class Wave10AsmDepthTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @Mock FindingRepository findingRepository;

    @Test
    void rankedTaxonomyAndFeed() {
        CloudAssetEntity host = new CloudAssetEntity();
        host.setId(UUID.randomUUID());
        host.setName("edge-api");
        host.setAssetType("ec2");
        host.setProvider("aws");
        host.setPublicExposure(true);
        host.setCriticality(4);
        host.setLastSeenAt(Instant.now());

        CloudAssetEdgeEntity edge = new CloudAssetEdgeEntity();
        edge.setId(UUID.randomUUID());
        edge.setFromAssetId(host.getId());
        edge.setToAssetId(host.getId());
        edge.setRelation("opens:tcp/22");

        FindingEntity finding = new FindingEntity();
        finding.setId(UUID.randomUUID());
        finding.setTitle("Public S3 bucket");
        finding.setSeverity(Severity.HIGH);
        finding.setCategory(FindingCategory.NETWORK);
        finding.setSubCategory("EXPOSURE_PUBLIC");
        finding.setStatus(FindingStatus.OPEN);
        finding.setFirstSeen(Instant.now());

        when(assetRepository.findAll()).thenReturn(List.of(host));
        when(edgeRepository.findAll()).thenReturn(List.of(edge));
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of(finding));

        AttackSurfaceService asm = new AttackSurfaceService(assetRepository, edgeRepository);
        AsmDepthService svc = new AsmDepthService(asm, assetRepository, findingRepository);

        Map<String, Object> ranked = svc.ranked(10, null);
        assertTrue(((Number) ranked.get("count")).intValue() >= 1);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> surfaces = (List<Map<String, Object>>) ranked.get("surfaces");
        assertTrue(surfaces.get(0).get("serviceLabels").toString().contains("ssh"));

        Map<String, Object> tax = svc.portTaxonomy(null);
        assertTrue(((Number) tax.get("adminRemoteListeners")).intValue() >= 1);
        assertEquals("ssh", ((Map<?, ?>) tax.get("byService")).keySet().iterator().next());

        Map<String, Object> feed = svc.exposureFeed(14, 20, null);
        assertTrue(((Number) feed.get("count")).intValue() >= 1);

        List<Map<String, Object>> classified = AsmDepthService.classifyPorts(List.of("opens:tcp/443", "opens:tcp/3306"));
        assertEquals(2, classified.size());
        assertEquals("https", classified.get(0).get("service"));
        assertEquals("database", classified.get(1).get("family"));
    }
}
