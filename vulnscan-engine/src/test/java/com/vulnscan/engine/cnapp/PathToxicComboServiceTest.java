package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrSyncedAssetEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.EdrSyncedAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.HostVulnRepository;
import com.vulnscan.core.spi.FindingDraft;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class PathToxicComboServiceTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @Mock HostVulnRepository hostVulnRepository;
    @Mock EdrAgentRepository agentRepository;
    @Mock EdrSyncedAssetRepository syncedAssetRepository;
    @Mock FindingRepository findingRepository;
    @InjectMocks PathToxicComboService service;

    @Test
    void emitsToxicWhenOpenPortIdentityAndSensitiveCoLocate() {
        UUID ec2 = UUID.randomUUID();
        UUID sg = UUID.randomUUID();
        UUID role = UUID.randomUUID();
        UUID bucket = UUID.randomUUID();

        CloudAssetEntity compute = asset("ec2", "i-1", ec2, true, null);
        CloudAssetEntity group = asset("security-group", "sg-1", sg, false, null);
        CloudAssetEntity iam = asset("iam-role", "Admin", role, false, "{\"AdministratorAccess\":true}");
        CloudAssetEntity data = asset("s3", "pii-data", bucket, false, null);
        data.setTagsJson("{\"classification\":[\"PII\"]}");

        CloudAssetEdgeEntity open = edge(sg, ec2, "opens:tcp/22");
        CloudAssetEdgeEntity assumes = edge(ec2, role, "assumes");
        CloudAssetEdgeEntity sens = edge(role, bucket, "contains-sensitive");

        FindingEntity relatedFinding = new FindingEntity();
        relatedFinding.setId(UUID.randomUUID());
        relatedFinding.setTitle("Open finding on i-1");
        relatedFinding.setSeverity(Severity.HIGH);
        relatedFinding.setLocation("i-1:app.jar");

        when(assetRepository.findAll()).thenReturn(List.of(compute, group, iam, data));
        when(edgeRepository.findAll()).thenReturn(List.of(open, assumes, sens));
        when(agentRepository.findAll()).thenReturn(List.of());
        when(syncedAssetRepository.findByKindOrderByNameAsc("falco")).thenReturn(List.of());
        when(hostVulnRepository.findByHostnameIgnoreCase(anyString())).thenReturn(List.of());
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of(relatedFinding));

        List<FindingDraft> toxic = service.evaluate();
        assertTrue(toxic.stream().anyMatch(f -> "TOXIC_COMBO_PATH".equals(f.getSubCategory())));

        var report = service.evaluateReport(null);
        assertTrue(((Number) report.get("count")).intValue() >= 1);
        @SuppressWarnings("unchecked")
        var items = (java.util.List<java.util.Map<String, Object>>) report.get("toxicPaths");
        assertTrue(items.get(0).containsKey("hopDetails"));
        assertTrue(items.get(0).containsKey("signals"));

        @SuppressWarnings("unchecked")
        var hopDetails = (List<java.util.Map<String, Object>>) items.get(0).get("hopDetails");
        var assetHop = hopDetails.stream().filter(h -> "asset".equals(h.get("kind"))).findFirst().orElseThrow();
        assertEquals("ec2:i-1", assetHop.get("label"));
        assertEquals("i-1", assetHop.get("name"));
        assertEquals("ec2", assetHop.get("type"));

        assertTrue(items.get(0).containsKey("findingRefs"));
        @SuppressWarnings("unchecked")
        var findingRefs = (List<java.util.Map<String, Object>>) items.get(0).get("findingRefs");
        assertTrue(findingRefs.stream().anyMatch(r -> relatedFinding.getId().toString().equals(r.get("findingId"))));
    }

    @Test
    void emitsPublicOpenPortAgentGap() {
        UUID ec2 = UUID.randomUUID();
        UUID sg = UUID.randomUUID();
        CloudAssetEntity compute = asset("ec2", "i-naked", ec2, true, null);
        CloudAssetEntity group = asset("security-group", "sg-1", sg, false, null);
        when(assetRepository.findAll()).thenReturn(List.of(compute, group));
        when(edgeRepository.findAll()).thenReturn(List.of(edge(sg, ec2, "opens:tcp/22")));
        when(agentRepository.findAll()).thenReturn(List.of());
        when(syncedAssetRepository.findByKindOrderByNameAsc("falco")).thenReturn(List.of());
        when(hostVulnRepository.findByHostnameIgnoreCase(anyString())).thenReturn(List.of());

        List<FindingDraft> toxic = service.evaluate();
        assertTrue(toxic.stream().anyMatch(f -> f.getTitle() != null
                && f.getTitle().toLowerCase().contains("no edr agent")));
    }

    @Test
    void emitsPublicFalcoToxicPath() {
        UUID ec2 = UUID.randomUUID();
        UUID sg = UUID.randomUUID();
        CloudAssetEntity compute = asset("ec2", "api-host", ec2, true, null);
        CloudAssetEntity group = asset("security-group", "sg-1", sg, false, null);
        EdrSyncedAssetEntity falco = new EdrSyncedAssetEntity();
        falco.setKind("falco");
        falco.setStatus("critical");
        falco.setName("Write below binary dir @ api-host");

        when(assetRepository.findAll()).thenReturn(List.of(compute, group));
        when(edgeRepository.findAll()).thenReturn(List.of(edge(sg, ec2, "opens:tcp/443")));
        when(agentRepository.findAll()).thenReturn(List.of());
        when(syncedAssetRepository.findByKindOrderByNameAsc("falco")).thenReturn(List.of(falco));
        when(hostVulnRepository.findByHostnameIgnoreCase(anyString())).thenReturn(List.of());

        List<FindingDraft> toxic = service.evaluate();
        assertTrue(toxic.stream().anyMatch(f -> f.getTitle() != null
                && f.getTitle().toLowerCase().contains("falco")));
    }

    private static CloudAssetEntity asset(String type, String name, UUID id, boolean pub, String meta) {
        CloudAssetEntity a = new CloudAssetEntity();
        a.setId(id);
        a.setProvider("aws");
        a.setAssetType(type);
        a.setName(name);
        a.setExternalId(name);
        a.setPublicExposure(pub);
        a.setMetadataJson(meta);
        return a;
    }

    private static CloudAssetEdgeEntity edge(UUID from, UUID to, String rel) {
        CloudAssetEdgeEntity e = new CloudAssetEdgeEntity();
        e.setId(UUID.randomUUID());
        e.setFromAssetId(from);
        e.setToAssetId(to);
        e.setRelation(rel);
        return e;
    }
}
