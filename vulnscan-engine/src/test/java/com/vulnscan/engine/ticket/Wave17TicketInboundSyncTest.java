package com.vulnscan.engine.ticket;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RemediationCampaignEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.config.VulnScanProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class Wave17TicketInboundSyncTest {

    @Mock RemediationCampaignRepository campaignRepository;
    @Mock FindingRepository findingRepository;
    @Mock AuditService auditService;
    @Mock JiraFieldMapService jiraFieldMapService;

    VulnScanProperties properties;
    TicketInboundSyncService svc;

    @BeforeEach
    void setUp() {
        properties = new VulnScanProperties();
        when(jiraFieldMapService.applyInbound(any(), any(), any()))
                .thenReturn(Map.of("applied", 0, "fields", Map.of()));
        svc = new TicketInboundSyncService(campaignRepository, findingRepository, auditService,
                properties, jiraFieldMapService);
    }

    @Test
    void mapsJiraDoneToFixedCampaign() {
        RemediationCampaignEntity c = new RemediationCampaignEntity();
        c.setId(UUID.randomUUID());
        c.setCampaignKey("camp-1");
        c.setStatus("OPEN");
        c.setTicketKey("SEC-42");
        when(campaignRepository.findAll()).thenReturn(List.of(c));
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of());

        Map<String, Object> out = svc.apply(Map.of(
                "issue", Map.of(
                        "key", "SEC-42",
                        "fields", Map.of("status", Map.of("name", "Done")))));

        assertEquals("FIXED", out.get("mappedStatus"));
        assertEquals(true, out.get("matched"));
        ArgumentCaptor<RemediationCampaignEntity> cap = ArgumentCaptor.forClass(RemediationCampaignEntity.class);
        verify(campaignRepository).save(cap.capture());
        assertEquals("FIXED", cap.getValue().getStatus());
    }

    @Test
    void closesFindingWhenTicketResolved() {
        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setStatus(FindingStatus.OPEN);
        f.setRemediation("Ticket VS-99 at sometime");
        when(campaignRepository.findAll()).thenReturn(List.of());
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of(f));

        Map<String, Object> out = svc.apply(Map.of("ticketKey", "VS-99", "status", "Resolved"));
        assertEquals(true, out.get("matched"));
        verify(findingRepository).save(any());
        assertEquals(FindingStatus.FIXED, f.getStatus());
    }

    @Test
    void secretGate() {
        assertFalse(svc.secretConfigured());
        assertTrue(svc.secretMatches(null));
        properties.getTicket().setWebhookSecret("s3cret");
        assertTrue(svc.secretConfigured());
        assertFalse(svc.secretMatches("nope"));
        assertTrue(svc.secretMatches("s3cret"));
    }

    @Test
    void mapCampaignStatusHeuristics() {
        assertEquals("FIXED", TicketInboundSyncService.mapCampaignStatus("Done"));
        assertEquals("IN_PROGRESS", TicketInboundSyncService.mapCampaignStatus("In Progress"));
        assertEquals("OPEN", TicketInboundSyncService.mapCampaignStatus("To Do"));
    }

    @Test
    void wave24CommentAndAssigneeSync() {
        RemediationCampaignEntity c = new RemediationCampaignEntity();
        c.setId(UUID.randomUUID());
        c.setCampaignKey("camp-2");
        c.setStatus("OPEN");
        c.setTicketKey("SEC-99");
        when(campaignRepository.findAll()).thenReturn(List.of(c));
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of());

        Map<String, Object> out = svc.apply(Map.of(
                "ticketKey", "SEC-99",
                "comment", "Need patch window",
                "assignee", "alice@example.com",
                "issue", Map.of(
                        "key", "SEC-99",
                        "fields", Map.of(
                                "assignee", Map.of("displayName", "Alice"),
                                "status", Map.of("name", "In Progress")))));

        assertEquals(true, out.get("matched"));
        assertEquals("IN_PROGRESS", out.get("mappedStatus"));
        ArgumentCaptor<RemediationCampaignEntity> cap = ArgumentCaptor.forClass(RemediationCampaignEntity.class);
        verify(campaignRepository).save(cap.capture());
        assertEquals("IN_PROGRESS", cap.getValue().getStatus());
        assertTrue(cap.getValue().getAssignee() != null && !cap.getValue().getAssignee().isBlank());
        assertTrue(cap.getValue().getPlaybookHint() != null
                && cap.getValue().getPlaybookHint().contains("Need patch window"));
    }
}
