package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.HostVulnRepository;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.correlate.ThreatIntelService;
import com.vulnscan.engine.external.ChainguardCatalogSyncService;
import com.vulnscan.engine.external.ProcessRunner;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class ImageAgentlessServiceTest {

    @Mock ProcessRunner processRunner;
    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @Mock SbomRepository sbomRepository;
    @Mock FindingRepository findingRepository;
    @Mock HostVulnRepository hostVulnRepository;
    @Mock ThreatIntelService threatIntel;
    @Mock ChainguardCatalogSyncService chainguardCatalogSync;
    @InjectMocks ImageAgentlessService service;

    @Test
    void joinsSbomDigestToImageAndFinding() {
        lenient().when(chainguardCatalogSync.suggestRemediationHint(anyString())).thenReturn(null);
        String dig = "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        CloudAssetEntity wl = new CloudAssetEntity();
        wl.setId(UUID.randomUUID());
        wl.setProvider("aws");
        wl.setAssetType("ecs-service");
        wl.setExternalId("svc-1");
        wl.setName("api");
        wl.setMetadataJson("{\"imageDigest\":\"" + dig + "\"}");

        SbomEntity sbom = new SbomEntity();
        sbom.setId(UUID.randomUUID());
        sbom.setTarget("oci://" + dig);
        sbom.setContent("{}");
        sbom.setImageDigest(dig);
        sbom.setFormat("CycloneDX");

        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setTitle("CVE in image");
        f.setCveId("CVE-2024-1234");
        f.setSeverity(Severity.CRITICAL);
        f.setCategory(FindingCategory.CVE);
        f.setStatus(FindingStatus.OPEN);
        f.setLocation(dig);
        f.setPackageName("openssl");

        when(processRunner.commandExists("aws")).thenReturn(false);
        when(assetRepository.findAll()).thenReturn(List.of(wl));
        lenient().when(assetRepository.findByProviderAndExternalId(anyString(), anyString()))
                .thenReturn(Optional.empty());
        when(assetRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        lenient().when(edgeRepository.existsByFromAssetIdAndToAssetIdAndRelation(any(), any(), anyString()))
                .thenReturn(false);
        lenient().when(edgeRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(edgeRepository.findAll()).thenReturn(List.of());
        when(sbomRepository.findAll()).thenReturn(List.of(sbom));
        when(sbomRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(findingRepository.findAll()).thenReturn(List.of(f));
        when(hostVulnRepository.findByProviderAndHostnameAndCveId(anyString(), anyString(), anyString()))
                .thenReturn(Optional.empty());
        lenient().when(hostVulnRepository.findByHostnameIgnoreCase(anyString())).thenReturn(List.of());
        when(hostVulnRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(threatIntel.isKev("CVE-2024-1234")).thenReturn(true);
        when(threatIntel.epss("CVE-2024-1234")).thenReturn(0.9);

        List<FindingDraft> out = service.scan("aws:us-east-1", "");
        assertTrue(out.stream().anyMatch(d -> "IMAGE_AGENTLESS_SUMMARY".equals(d.getSubCategory())));
        assertTrue(out.stream().anyMatch(d -> "IMAGE_AGENTLESS_CVE".equals(d.getSubCategory())));
        assertTrue(out.stream().anyMatch(FindingDraft::isKev));
    }
}
