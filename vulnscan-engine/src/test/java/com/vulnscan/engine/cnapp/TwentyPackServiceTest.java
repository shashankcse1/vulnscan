package com.vulnscan.engine.cnapp;

import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.AsmExposureSnapshotRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.EdrIncidentRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.HostVulnRepository;
import com.vulnscan.core.repository.IastEventRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.core.repository.RepositoryRepository;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.core.repository.ScheduleRepository;
import com.vulnscan.core.repository.SuppressionRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class TwentyPackServiceTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock AsmExposureSnapshotRepository snapshotRepository;
    @Mock AsmHistoryService asmHistoryService;
    @Mock EdrAgentRepository agentRepository;
    @Mock EdrIncidentRepository incidentRepository;
    @Mock HostVulnRepository hostVulnRepository;
    @Mock FindingRepository findingRepository;
    @Mock RemediationCampaignRepository campaignRepository;
    @Mock SbomRepository sbomRepository;
    @Mock RepositoryRepository repositoryRepository;
    @Mock IastEventRepository iastEventRepository;
    @Mock SuppressionRepository suppressionRepository;
    @Mock ScheduleRepository scheduleRepository;
    @Mock ApplicationRepository applicationRepository;

    TwentyCloudService cloud;
    TwentyIdentityRuntimeService identity;
    TwentyAppSecService appSec;
    TwentyProgramService program;
    TwentyPackBriefService brief;

    @BeforeEach
    void setUp() {
        when(assetRepository.findAll()).thenReturn(List.of());
        when(snapshotRepository.findByCapturedAtAfterOrderByCapturedAtDesc(any())).thenReturn(List.of());
        when(asmHistoryService.history(anyInt(), anyInt(), isNull()))
                .thenReturn(Map.of("appeared", List.of(), "disappeared", List.of(), "changed", List.of()));
        when(agentRepository.findAll()).thenReturn(List.of());
        when(incidentRepository.findAll()).thenReturn(List.of());
        when(hostVulnRepository.findAll()).thenReturn(List.of());
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of());
        when(campaignRepository.findAll()).thenReturn(List.of());
        when(sbomRepository.findAll()).thenReturn(List.of());
        when(repositoryRepository.findAll()).thenReturn(List.of());
        when(iastEventRepository.findTop100ByOrderByCreatedAtDesc()).thenReturn(List.of());
        when(suppressionRepository.findAll()).thenReturn(List.of());
        when(scheduleRepository.findAll()).thenReturn(List.of());
        when(applicationRepository.findAll()).thenReturn(List.of());

        cloud = new TwentyCloudService(assetRepository, asmHistoryService, snapshotRepository);
        identity = new TwentyIdentityRuntimeService(assetRepository, agentRepository, incidentRepository,
                hostVulnRepository, findingRepository, campaignRepository);
        appSec = new TwentyAppSecService(findingRepository, sbomRepository, repositoryRepository,
                iastEventRepository, suppressionRepository);
        program = new TwentyProgramService(campaignRepository, findingRepository, snapshotRepository,
                scheduleRepository, repositoryRepository, applicationRepository);
        brief = new TwentyPackBriefService(cloud, identity, appSec, program);
    }

    @Test
    void eachCapabilityReturnsCueAndCount() {
        assertCue(cloud.publicDbNoPrivateLink(10, null));
        assertCue(cloud.kmsKeyRotationMissing(10, null));
        assertCue(cloud.sharedPublicSnapshots(10, null));
        assertCue(cloud.apiGwWithoutWaf(10, null));
        assertCue(cloud.asmAppearedHighRisk(10, null));
        assertCue(identity.imdsv1Enabled(10, null));
        assertCue(identity.podsMissingWorkloadIdentity(10, null));
        assertCue(identity.edrAgentsOfflineCritical(10, null));
        assertCue(identity.openIncidentsNoCampaign(10, null));
        assertCue(identity.hostVulnCriticalUnticketed(10, null));
        assertCue(appSec.maliciousPackageBacklog(10, null));
        assertCue(appSec.scaPackageMissingFromSbom(10, null));
        assertCue(appSec.reposHighFindingsNoOwners(10, null));
        assertCue(appSec.iastLangCoverageGaps(10, null));
        assertCue(appSec.suppressionsExpiringUnticketed(10, null));
        assertCue(program.campaignsWithoutTicket(10, null));
        assertCue(program.campaignFindingStatusDrift(10, null));
        assertCue(program.asmRiskRisingSurfaces(10, null));
        assertCue(program.scheduleGapsForHotRepos(10, null));
        assertCue(program.appsWithoutOwnerCoverage(10, null));
    }

    @Test
    void briefHasTwentyCapabilities() {
        Map<String, Object> b = brief.brief(null);
        assertEquals(20, b.get("capabilityCount"));
        @SuppressWarnings("unchecked")
        List<?> caps = (List<?>) b.get("capabilities");
        assertEquals(20, caps.size());
        assertNotNull(b.get("cue"));
    }

    private static void assertCue(Map<String, Object> m) {
        assertNotNull(m.get("cue"));
        assertTrue(m.get("count") instanceof Number);
        assertTrue(m.get("items") instanceof List);
    }
}
