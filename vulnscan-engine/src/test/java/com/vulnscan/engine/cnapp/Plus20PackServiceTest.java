package com.vulnscan.engine.cnapp;

import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.EdrPolicyRepository;
import com.vulnscan.core.repository.EdrSyncedAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.core.repository.RepositoryRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.core.repository.ScheduleRepository;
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
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class Plus20PackServiceTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @Mock EdrPolicyRepository policyRepository;
    @Mock EdrAgentRepository agentRepository;
    @Mock EdrSyncedAssetRepository syncedAssetRepository;
    @Mock FindingRepository findingRepository;
    @Mock ScanJobRepository scanJobRepository;
    @Mock RemediationCampaignRepository campaignRepository;
    @Mock ApplicationRepository applicationRepository;
    @Mock ScheduleRepository scheduleRepository;
    @Mock RepositoryRepository repositoryRepository;

    Plus20CloudService cloud;
    Plus20IdentityRuntimeService identity;
    Plus20AppSecService appSec;
    Plus20ProgramService program;
    Plus20PackBriefService brief;

    @BeforeEach
    void setUp() {
        when(assetRepository.findAll()).thenReturn(List.of());
        when(edgeRepository.findAll()).thenReturn(List.of());
        when(policyRepository.findAllByOrderByNameAsc()).thenReturn(List.of());
        when(agentRepository.count()).thenReturn(0L);
        when(syncedAssetRepository.findByKindOrderByNameAsc("osquery")).thenReturn(List.of());
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of());
        when(scanJobRepository.findAll()).thenReturn(List.of());
        when(campaignRepository.findAll()).thenReturn(List.of());
        when(applicationRepository.findAll()).thenReturn(List.of());
        when(scheduleRepository.findAll()).thenReturn(List.of());
        when(repositoryRepository.findAll()).thenReturn(List.of());

        cloud = new Plus20CloudService(assetRepository, edgeRepository);
        identity = new Plus20IdentityRuntimeService(assetRepository, policyRepository,
                agentRepository, syncedAssetRepository);
        appSec = new Plus20AppSecService(findingRepository, scanJobRepository);
        program = new Plus20ProgramService(campaignRepository, applicationRepository,
                scheduleRepository, repositoryRepository);
        brief = new Plus20PackBriefService(cloud, identity, appSec, program);
    }

    @Test
    void eachCapabilityReturnsCue() {
        assertCue(cloud.publicMessageBrokers(10, null));
        assertCue(cloud.defaultVpcResources(10, null));
        assertCue(cloud.trailNotMultiRegion(10, null));
        assertCue(cloud.backupVaultGaps(10, null));
        assertCue(cloud.lbAdminPortsNoWaf(10, null));
        assertCue(identity.weakPasswordPolicy(10, null));
        assertCue(identity.k8sSaWildcard(10, null));
        assertCue(identity.edrPolicyDisabled(10, null));
        assertCue(identity.edrPolicyZeroHosts(10, null));
        assertCue(identity.osqueryRiskyListeners(10, null));
        assertCue(appSec.containerRootUser(10, null));
        assertCue(appSec.secretRotationOverdue(10, null));
        assertCue(appSec.failedScansBacklog(10, null));
        assertCue(appSec.duplicateOpenFingerprints(10, null));
        assertCue(appSec.engineFallbackHeavy(10, null));
        assertCue(program.campaignsOverdue(10, null));
        assertCue(program.highRiskApplications(10, null));
        assertCue(program.schedulesNeverRun(10, null));
        assertCue(program.reposNeverScanned(10, null));
        assertCue(program.ticketedCampaignsStale(10, null));
    }

    @Test
    void briefHasTwenty() {
        Map<String, Object> b = brief.brief(null);
        assertEquals(20, b.get("capabilityCount"));
        assertNotNull(b.get("cue"));
    }

    private static void assertCue(Map<String, Object> m) {
        assertNotNull(m.get("cue"));
        assertTrue(m.get("count") instanceof Number);
        assertTrue(m.get("items") instanceof List);
    }
}
