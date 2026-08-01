package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.HostVulnRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AttackPathRankerServiceTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @Mock FindingRepository findingRepository;
    @Mock EdrAgentRepository agentRepository;
    @Mock HostVulnRepository hostVulnRepository;
    @InjectMocks AttackPathRankerService service;

    @Test
    void ranksPublicPathWithOpenPort() {
        UUID ec2 = UUID.randomUUID();
        UUID sg = UUID.randomUUID();
        CloudAssetEntity compute = new CloudAssetEntity();
        compute.setId(ec2);
        compute.setProvider("aws");
        compute.setAssetType("ec2");
        compute.setName("i-abc");
        compute.setExternalId("i-abc");
        compute.setPublicExposure(true);
        CloudAssetEntity group = new CloudAssetEntity();
        group.setId(sg);
        group.setProvider("aws");
        group.setAssetType("security-group");
        group.setName("sg-open");
        group.setExternalId("sg-open");
        CloudAssetEdgeEntity e = new CloudAssetEdgeEntity();
        e.setId(UUID.randomUUID());
        e.setFromAssetId(sg);
        e.setToAssetId(ec2);
        e.setRelation("opens:tcp/22");
        when(assetRepository.findAll()).thenReturn(List.of(compute, group));
        when(edgeRepository.findAll()).thenReturn(List.of(e));
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of());
        when(agentRepository.findAll()).thenReturn(List.of());
        when(hostVulnRepository.findByHostnameIgnoreCase(anyString())).thenReturn(List.of());

        compute.setTagsJson("{\"owner\":\"platform-team\",\"team\":\"secops\"}");
        Map<String, Object> res = service.rankedPaths(10);
        assertTrue(((Number) res.get("count")).intValue() >= 1);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> paths = (List<Map<String, Object>>) res.get("paths");
        assertTrue(((Number) paths.get(0).get("score")).intValue() >= 40);
        assertTrue(paths.get(0).containsKey("owners"));
        @SuppressWarnings("unchecked")
        List<String> owners = (List<String>) paths.get(0).get("owners");
        assertTrue(owners.contains("platform-team"));
        assertTrue(paths.get(0).containsKey("hopDetails"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> hops = (List<Map<String, Object>>) paths.get(0).get("hopDetails");
        assertTrue(hops.stream().anyMatch(h -> "entry".equals(h.get("kind"))));
        assertTrue(hops.stream().anyMatch(h -> "asset".equals(h.get("kind")) && ec2.toString().equals(h.get("assetId"))));
    }

    @Test
    void ownersFromTagsParsesOwnerFields() {
        assertEquals(List.of("alice", "bob"), AttackPathRankerService.ownersFromTags(
                "{\"owners\":\"alice, bob\",\"env\":\"prod\"}"));
        assertTrue(AttackPathRankerService.ownersFromTags(null).isEmpty());
    }

    @Test
    void ranksPathWalkingAssumesAndRunsOn() {
        UUID ec2 = UUID.randomUUID();
        UUID role = UUID.randomUUID();
        UUID bucket = UUID.randomUUID();
        CloudAssetEntity compute = new CloudAssetEntity();
        compute.setId(ec2);
        compute.setProvider("aws");
        compute.setAssetType("ec2");
        compute.setName("i-pub");
        compute.setExternalId("i-pub");
        compute.setPublicExposure(true);
        CloudAssetEntity iam = new CloudAssetEntity();
        iam.setId(role);
        iam.setProvider("aws");
        iam.setAssetType("iam-role");
        iam.setName("AdminRole");
        iam.setExternalId("arn:aws:iam::1:role/AdminRole");
        CloudAssetEntity data = new CloudAssetEntity();
        data.setId(bucket);
        data.setProvider("aws");
        data.setAssetType("s3");
        data.setName("pii-bucket");
        data.setExternalId("s3://pii-bucket");
        data.setTagsJson("{\"classification\":[\"PII\"]}");
        CloudAssetEdgeEntity assumes = new CloudAssetEdgeEntity();
        assumes.setId(UUID.randomUUID());
        assumes.setFromAssetId(ec2);
        assumes.setToAssetId(role);
        assumes.setRelation("assumes");
        CloudAssetEdgeEntity sens = new CloudAssetEdgeEntity();
        sens.setId(UUID.randomUUID());
        sens.setFromAssetId(role);
        sens.setToAssetId(bucket);
        sens.setRelation("contains-sensitive");
        when(assetRepository.findAll()).thenReturn(List.of(compute, iam, data));
        when(edgeRepository.findAll()).thenReturn(List.of(assumes, sens));
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of());
        when(agentRepository.findAll()).thenReturn(List.of());
        when(hostVulnRepository.findByHostnameIgnoreCase(anyString())).thenReturn(List.of());

        Map<String, Object> res = service.rankedPaths(10);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> paths = (List<Map<String, Object>>) res.get("paths");
        assertTrue(paths.stream().anyMatch(p -> String.valueOf(p.get("rationale")).contains("identity")));
    }
}
