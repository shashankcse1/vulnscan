package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrAgentEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CloudEdrCoverageServiceTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock EdrAgentRepository agentRepository;
    @InjectMocks CloudEdrCoverageService service;

    @Test
    void listsPublicComputeWithoutAgent() {
        CloudAssetEntity uncovered = new CloudAssetEntity();
        uncovered.setId(UUID.randomUUID());
        uncovered.setProvider("aws");
        uncovered.setAssetType("ec2");
        uncovered.setName("i-naked");
        uncovered.setExternalId("i-naked");
        uncovered.setPublicExposure(true);
        CloudAssetEntity covered = new CloudAssetEntity();
        covered.setId(UUID.randomUUID());
        covered.setProvider("aws");
        covered.setAssetType("ec2");
        covered.setName("web01.prod.local");
        covered.setExternalId("i-covered");
        covered.setPublicExposure(true);
        EdrAgentEntity agent = new EdrAgentEntity();
        agent.setId(UUID.randomUUID());
        agent.setProvider("crowdstrike");
        agent.setHostname("web01.prod.local");
        when(assetRepository.findAll()).thenReturn(List.of(uncovered, covered));
        when(agentRepository.findAll()).thenReturn(List.of(agent));

        Map<String, Object> res = service.uncoveredPublicCompute(20, null);
        assertEquals(2, res.get("publicCompute"));
        assertEquals(1, res.get("coveredPublicCompute"));
        assertEquals(1, res.get("uncoveredPublicCompute"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> rows = (List<Map<String, Object>>) res.get("uncovered");
        assertEquals("i-naked", rows.get(0).get("name"));
    }
}
