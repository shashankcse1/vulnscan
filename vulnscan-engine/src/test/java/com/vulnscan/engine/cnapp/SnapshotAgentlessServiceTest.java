package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.HostVulnRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.correlate.ThreatIntelService;
import com.vulnscan.engine.external.ProcessRunner;
import com.vulnscan.engine.external.TrivyFsRunner;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class SnapshotAgentlessServiceTest {

    @Mock ProcessRunner processRunner;
    @Mock TrivyFsRunner trivyFsRunner;
    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @Mock HostVulnRepository hostVulnRepository;
    @Mock ThreatIntelService threatIntel;
    @InjectMocks SnapshotAgentlessService service;

    @Test
    void readOnlyAwsSkipsWhenCliMissingAndStillSummarizes() {
        CloudAssetEntity ec2 = new CloudAssetEntity();
        ec2.setId(UUID.randomUUID());
        ec2.setProvider("aws");
        ec2.setAssetType("ec2");
        ec2.setExternalId("i-abc");
        ec2.setName("i-abc");
        ec2.setPublicExposure(true);
        ec2.setMetadataJson("{\"instance\":{\"BlockDeviceMappings\":[{\"Ebs\":{\"VolumeId\":\"vol-111\"}}]}}");

        when(processRunner.commandExists("aws")).thenReturn(false);
        when(assetRepository.findAll()).thenReturn(List.of(ec2));
        when(assetRepository.findByProviderAndExternalId(anyString(), anyString())).thenReturn(Optional.empty());
        when(assetRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(edgeRepository.existsByFromAssetIdAndToAssetIdAndRelation(any(), any(), anyString()))
                .thenReturn(false);
        when(edgeRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(edgeRepository.findAll()).thenReturn(List.of());
        when(trivyFsRunner.available()).thenReturn(false);

        List<FindingDraft> out = service.scan("aws:us-east-1", "", Map.of());
        assertTrue(out.stream().anyMatch(d -> "SNAPSHOT_AGENTLESS_SUMMARY".equals(d.getSubCategory())));
        assertTrue(out.stream().anyMatch(d -> d.getDescription() != null
                && d.getDescription().contains("mode=read-only")));
        assertTrue(out.stream().anyMatch(d -> d.getTitle() != null
                && d.getTitle().toLowerCase().contains("filesystem scan skipped")));
    }

    @Test
    void refusesSystemRootMount() {
        when(processRunner.commandExists("aws")).thenReturn(false);
        when(assetRepository.findAll()).thenReturn(List.of());
        when(edgeRepository.findAll()).thenReturn(List.of());
        when(trivyFsRunner.available()).thenReturn(true);

        List<FindingDraft> out = service.scan("aws", "", Map.of(
                "scanFilesystem", "true",
                "mountPath", "/"));
        assertTrue(out.stream().anyMatch(d -> d.getTitle() != null
                && d.getTitle().toLowerCase().contains("refusing")));
    }
}
