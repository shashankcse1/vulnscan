package com.vulnscan.engine.cnapp;

import com.vulnscan.core.repository.AuditEventRepository;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.ComplianceSnapshotRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.EdrAlertRepository;
import com.vulnscan.core.repository.EdrIocRepository;
import com.vulnscan.core.repository.EdrSyncedAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.core.repository.TenantRepository;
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
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class Next20PackServiceTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @Mock EdrAgentRepository agentRepository;
    @Mock EdrAlertRepository alertRepository;
    @Mock EdrIocRepository iocRepository;
    @Mock EdrSyncedAssetRepository syncedAssetRepository;
    @Mock FindingRepository findingRepository;
    @Mock SbomRepository sbomRepository;
    @Mock ComplianceSnapshotRepository complianceSnapshotRepository;
    @Mock RemediationCampaignRepository campaignRepository;
    @Mock AuditEventRepository auditEventRepository;
    @Mock TenantRepository tenantRepository;

    Next20CloudService cloud;
    Next20IdentityRuntimeService identity;
    Next20AppSecService appSec;
    Next20ProgramService program;
    Next20PackBriefService brief;

    @BeforeEach
    void setUp() {
        when(assetRepository.findAll()).thenReturn(List.of());
        when(edgeRepository.findAll()).thenReturn(List.of());
        when(agentRepository.findAll()).thenReturn(List.of());
        when(alertRepository.findTop100ByOrderByCreatedAtDesc()).thenReturn(List.of());
        when(iocRepository.findTop200ByOrderByCreatedAtDesc()).thenReturn(List.of());
        when(syncedAssetRepository.findByKindOrderByNameAsc(any())).thenReturn(List.of());
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of());
        when(sbomRepository.findAll()).thenReturn(List.of());
        when(complianceSnapshotRepository.findTop200ByOrderByCapturedAtDesc()).thenReturn(List.of());
        when(campaignRepository.findAll()).thenReturn(List.of());
        when(auditEventRepository.findTop100ByOrderByCreatedAtDesc()).thenReturn(List.of());
        when(tenantRepository.findAll()).thenReturn(List.of());

        cloud = new Next20CloudService(assetRepository, edgeRepository);
        identity = new Next20IdentityRuntimeService(assetRepository, agentRepository, alertRepository,
                iocRepository, syncedAssetRepository);
        appSec = new Next20AppSecService(findingRepository, sbomRepository);
        program = new Next20ProgramService(complianceSnapshotRepository, campaignRepository,
                findingRepository, auditEventRepository, tenantRepository);
        brief = new Next20PackBriefService(cloud, identity, appSec, program);
    }

    @Test
    void eachCapabilityReturnsCue() {
        assertCue(cloud.publicLambdaNoAuth(10, null));
        assertCue(cloud.openSearchPublic(10, null));
        assertCue(cloud.crossAccountTrusts(10, null));
        assertCue(cloud.unattachedElasticIps(10, null));
        assertCue(cloud.storageVersioningOff(10, null));
        assertCue(identity.rootAccountUsageCues(10, null));
        assertCue(identity.dormantAdminRoles(10, null));
        assertCue(identity.falcoShellSpawn(10, null));
        assertCue(identity.edrReducedFunctionality(10, null));
        assertCue(identity.iocUncontainedHosts(10, null));
        assertCue(appSec.secretsInIac(10, null));
        assertCue(appSec.cveEpssHighOpen(10, null));
        assertCue(appSec.provenanceGaps(10, null));
        assertCue(appSec.staleSbomReeval(10, null));
        assertCue(appSec.webAppXssBacklog(10, null));
        assertCue(program.complianceDriftRegressions(10, null));
        assertCue(program.campaignsUnassigned(10, null));
        assertCue(program.findingsSlaBreached(10, null));
        assertCue(program.auditTicketSyncFailures(10, null));
        assertCue(program.multiTenantOrphanFindings(10, null));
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
