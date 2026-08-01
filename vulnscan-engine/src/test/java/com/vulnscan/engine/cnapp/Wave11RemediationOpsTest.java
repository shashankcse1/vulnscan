package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RemediationCampaignEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.engine.ciem.CiemEntitlementService;
import com.vulnscan.engine.fix.FixPrService;
import com.vulnscan.engine.ticket.TicketingService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class Wave11RemediationOpsTest {

    @Mock FindingRepository findingRepository;
    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @Mock CiemEntitlementService ciemEntitlementService;
    @Mock ImageAgentlessService imageAgentlessService;
    @Mock RemediationCampaignRepository campaignRepository;
    @Mock TicketingService ticketingService;

    @Test
    void ticketCampaignCreatesRollupAndMembers() {
        UUID id = UUID.randomUUID();
        UUID fid = UUID.randomUUID();
        RemediationCampaignEntity e = new RemediationCampaignEntity();
        e.setId(id);
        e.setCampaignKey("SCA::lodash");
        e.setTitle("Remediate lodash");
        e.setStatus("OPEN");
        e.setFindingIdsJson("[\"" + fid + "\"]");
        e.setFindingCount(1);
        when(campaignRepository.findById(id)).thenReturn(Optional.of(e));
        when(campaignRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(ticketingService.createSummaryTicket(anyString(), anyString(), any(), any()))
                .thenReturn(Map.of("provider", "local", "ticketKey", "VS-CAMP", "ticketUrl", ""));
        when(ticketingService.createTicket(any(), any(), any()))
                .thenReturn(Map.of("ticketKey", "VS-FIND", "findingId", fid.toString()));

        DetectRemediationService svc = new DetectRemediationService(
                findingRepository, assetRepository, edgeRepository,
                ciemEntitlementService, imageAgentlessService, campaignRepository, ticketingService);
        Map<String, Object> out = svc.ticketCampaign(id, Map.of("provider", "local", "maxFindings", 1), null);
        assertEquals("VS-CAMP", out.get("ticketKey"));
        assertEquals(1, out.get("memberTicketCount"));
    }

    @Test
    void fixPrPrefersCampaignPackages() {
        FindingEntity preferred = new FindingEntity();
        preferred.setId(UUID.randomUUID());
        preferred.setCategory(FindingCategory.SCA);
        preferred.setSeverity(Severity.MEDIUM);
        preferred.setPackageName("lodash");
        preferred.setTitle("lodash");
        preferred.setStatus(FindingStatus.OPEN);
        FindingEntity other = new FindingEntity();
        other.setId(UUID.randomUUID());
        other.setCategory(FindingCategory.SAST);
        other.setSeverity(Severity.HIGH);
        other.setTitle("xss");
        other.setStatus(FindingStatus.OPEN);

        List<FindingEntity> selected = FixPrService.selectFindings(List.of(other, preferred), Set.of("lodash"));
        assertEquals("lodash", selected.get(0).getPackageName());
    }
}
