package com.vulnscan.engine.cnapp;

import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAlertRepository;
import com.vulnscan.core.repository.EdrSyncedAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.webhook.WebhookService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.when;

import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class FortyPackServiceTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @Mock FindingRepository findingRepository;
    @Mock SbomRepository sbomRepository;
    @Mock RemediationCampaignRepository campaignRepository;
    @Mock EdrAlertRepository alertRepository;
    @Mock EdrSyncedAssetRepository syncedAssetRepository;
    @Mock CloudEdrCoverageService cloudEdrCoverageService;
    @Mock AuditService auditService;
    @Mock WebhookService webhookService;
    @Mock CompliancePackService compliancePackService;
    @Mock PostureScoreService postureScoreService;

    FortyCloudService cloud;
    FortyIdentityRuntimeService identity;
    FortyAppSecService appSec;
    FortyProgramService program;
    FortyPackBriefService brief;

    @BeforeEach
    void setUp() {
        when(assetRepository.findAll()).thenReturn(List.of());
        when(edgeRepository.findAll()).thenReturn(List.of());
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of());
        when(sbomRepository.findAll()).thenReturn(List.of());
        when(campaignRepository.findAll()).thenReturn(List.of());
        when(alertRepository.findAll()).thenReturn(List.of());
        when(syncedAssetRepository.findByKindOrderByNameAsc(any())).thenReturn(List.of());
        when(cloudEdrCoverageService.uncoveredPublicCompute(anyInt(), isNull()))
                .thenReturn(Map.of("uncovered", List.of()));
        when(auditService.exportSince(any(), anyInt(), isNull())).thenReturn(List.of());
        when(webhookService.status()).thenReturn(Map.of("configured", false));
        when(webhookService.config()).thenReturn(Map.of("maskedHost", ""));
        when(compliancePackService.summary()).thenReturn(Map.of(
                "frameworks", List.of(), "failedControls", 0));
        when(postureScoreService.score(isNull())).thenReturn(Map.of("score", 80, "grade", "B"));

        cloud = new FortyCloudService(assetRepository, edgeRepository);
        identity = new FortyIdentityRuntimeService(assetRepository, edgeRepository, alertRepository,
                syncedAssetRepository, cloudEdrCoverageService);
        appSec = new FortyAppSecService(findingRepository, assetRepository, edgeRepository,
                sbomRepository, campaignRepository);
        program = new FortyProgramService(findingRepository, assetRepository, campaignRepository,
                auditService, webhookService, compliancePackService, postureScoreService);
        brief = new FortyPackBriefService(cloud, identity, appSec, program);
    }

    @Test
    void eachCloudMethodReturnsCueAndCount() {
        assertCue(cloud.publicStorageNoLogging(10, null));
        assertCue(cloud.unencryptedVolumes(10, null));
        assertCue(cloud.openSecurityGroups(10, null));
        assertCue(cloud.stalePublicIps(10, null));
        assertCue(cloud.abandonedLoadBalancers(10, null));
        assertCue(cloud.wildcardIam(10, null));
        assertCue(cloud.replicationGaps(10, null));
        assertCue(cloud.subdomainTakeoverRisk(10, null));
        assertCue(cloud.unusedNatGateways(10, null));
        assertCue(cloud.auditLogCoverageGaps(10, null));
    }

    @Test
    void eachIdentityRuntimeMethodReturnsCue() {
        assertCue(identity.breakGlassKeys(10, null));
        assertCue(identity.mfaAbsentAdmins(10, null));
        assertCue(identity.externalIdpTrusts(10, null));
        assertCue(identity.saKeyRotationOverdue(10, null));
        assertCue(identity.privilegedPodEscape(10, null));
        assertCue(identity.falcoPrivilegedJoins(10, null));
        assertCue(identity.lateralAdminPorts(10, null));
        assertCue(identity.osqueryPersistence(10, null));
        assertCue(identity.edrIsolationCandidates(10, null));
        assertCue(identity.beaconingAlerts(10, null));
    }

    @Test
    void eachAppSecMethodReturnsCue() {
        assertCue(appSec.publicSecrets(10, null));
        assertCue(appSec.dependencyConfusion(10, null));
        assertCue(appSec.unsignedImages(10, null));
        assertCue(appSec.missingSboms(10, null));
        assertCue(appSec.reachableKevNoTicket(10, null));
        assertCue(appSec.licenseViolations(10, null));
        assertCue(appSec.iacWithoutOwner(10, null));
        assertCue(appSec.publicSastHotspots(10, null));
        assertCue(appSec.mobileFirmwareBacklog(10, null));
        assertCue(appSec.iastWithoutCampaign(10, null));
    }

    @Test
    void eachProgramMethodReturnsCue() {
        assertCue(program.slaBreachedUnassigned(10, null));
        assertCue(program.stuckCampaigns(10, null));
        assertCue(program.duplicateClusters(10, null));
        assertCue(program.acceptedRiskReviewDue(10, null));
        assertCue(program.complianceFailsUnlinked(10, null));
        assertCue(program.tenantCoverageGaps(10, null));
        assertCue(program.auditAnomalies(10, null));
        assertCue(program.webhookGaps(10, null));
        assertCue(program.boardNarratives(10, null));
        assertCue(program.nextBestActions(10, null));
    }

    @Test
    void briefListsFortyCapabilities() {
        Map<String, Object> out = brief.brief(null);
        assertEquals(40, out.get("capabilityCount"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> caps = (List<Map<String, Object>>) out.get("capabilities");
        assertEquals(40, caps.size());
        assertTrue(String.valueOf(out.get("cue")).contains("Forty Pack"));
    }

    private static void assertCue(Map<String, Object> out) {
        assertNotNull(out.get("cue"));
        assertNotNull(out.get("count"));
        assertNotNull(out.get("items"));
    }
}
