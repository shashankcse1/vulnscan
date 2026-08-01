package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.HostVulnRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CnappPostureServiceTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @Mock EdrAgentRepository agentRepository;
    @Mock FindingRepository findingRepository;
    @Mock HostVulnRepository hostVulnRepository;

    @Test
    void coverageFlagsBarePublicCompute() {
        CloudAssetEntity ec2 = new CloudAssetEntity();
        ec2.setId(UUID.randomUUID());
        ec2.setProvider("aws");
        ec2.setAssetType("ec2");
        ec2.setExternalId("i-1");
        ec2.setName("web.example.com");
        ec2.setPublicExposure(true);
        when(assetRepository.findAll()).thenReturn(List.of(ec2));
        when(edgeRepository.findAll()).thenReturn(List.of());
        when(agentRepository.findAll()).thenReturn(List.of());
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of());
        when(hostVulnRepository.findTop200ByOrderByCreatedAtDesc()).thenReturn(List.of());
        when(hostVulnRepository.countBySeverity("CRITICAL")).thenReturn(0L);
        when(hostVulnRepository.countBySeverity("critical")).thenReturn(0L);

        CnappPostureService svc = new CnappPostureService(assetRepository, edgeRepository,
                agentRepository, findingRepository, hostVulnRepository);
        Map<String, Object> cov = svc.coverage();
        assertEquals(1, ((Number) cov.get("barePublicCompute")).intValue());
        assertTrue(((Number) cov.get("coveragePercent")).doubleValue() < 100);
        assertTrue(((List<?>) cov.get("attackPaths")).size() >= 1);
    }
}
