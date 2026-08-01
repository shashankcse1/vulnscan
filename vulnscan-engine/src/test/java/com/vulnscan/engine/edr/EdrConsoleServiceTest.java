package com.vulnscan.engine.edr;

import com.vulnscan.core.entity.EdrAgentEntity;
import com.vulnscan.core.entity.EdrAlertEntity;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.EdrAlertRepository;
import com.vulnscan.engine.audit.AuditService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class EdrConsoleServiceTest {

    @Mock EdrAgentRepository agentRepository;
    @Mock EdrAlertRepository alertRepository;
    @Mock AuditService auditService;

    EdrConsoleService service;

    @BeforeEach
    void setUp() {
        service = new EdrConsoleService(agentRepository, alertRepository, new EdrInventoryParser(), auditService);
    }

    @Test
    void ingestCreatesAlertsAndAgents() {
        when(agentRepository.findByProviderAndHostname(any(), any())).thenReturn(Optional.empty());
        when(agentRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(alertRepository.findByProviderAndExternalId(any(), any())).thenReturn(Optional.empty());
        when(alertRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        String json = """
                {"resources":[{"hostname":"host-a","status":"offline","device_id":"d1","agent_version":""}],
                 "alerts":[{"name":"Ransomware","severity":"critical","hostname":"host-a","description":"bad"}]}
                """;
        Map<String, Object> result = service.ingestJson(json, "crowdstrike");
        assertTrue(((Number) result.get("alertsCreated")).intValue() >= 1);
        assertTrue(((Number) result.get("agentsUpserted")).intValue() >= 1);
        verify(alertRepository).save(any(EdrAlertEntity.class));
    }

    @Test
    void triageUpdatesStatus() {
        UUID id = UUID.randomUUID();
        EdrAlertEntity a = new EdrAlertEntity();
        a.setId(id);
        a.setStatus("open");
        a.setTitle("t");
        a.setProvider("xdr");
        when(alertRepository.findById(id)).thenReturn(Optional.of(a));
        when(alertRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        EdrAlertEntity out = service.triage(id, "closed");
        assertEquals("closed", out.getStatus());
    }

    @Test
    void containMarksLocallyWithoutVendorCreds() {
        UUID id = UUID.randomUUID();
        EdrAgentEntity agent = new EdrAgentEntity();
        agent.setId(id);
        agent.setHostname("h1");
        agent.setProvider("xdr");
        when(agentRepository.findById(id)).thenReturn(Optional.of(agent));
        when(agentRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        Map<String, Object> result = service.contain(id,
                Map.of("confirmAction", true, "reason", "test-contain", "dryRun", false));
        assertTrue((Boolean) result.get("contained"));
        ArgumentCaptor<EdrAgentEntity> cap = ArgumentCaptor.forClass(EdrAgentEntity.class);
        verify(agentRepository).save(cap.capture());
        assertTrue(cap.getValue().isContained());
    }

    @Test
    void liftContainClearsLocalFlag() {
        UUID id = UUID.randomUUID();
        EdrAgentEntity agent = new EdrAgentEntity();
        agent.setId(id);
        agent.setHostname("h1");
        agent.setProvider("xdr");
        agent.setContained(true);
        when(agentRepository.findById(id)).thenReturn(Optional.of(agent));
        when(agentRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        Map<String, Object> result = service.liftContain(id,
                Map.of("confirmAction", true, "reason", "test-lift", "dryRun", false));
        assertEquals(false, result.get("contained"));
    }

    @Test
    void syncLiveSkipsWithoutCredentials() {
        when(agentRepository.count()).thenReturn(0L);
        when(agentRepository.findByStatusIgnoreCase(any())).thenReturn(List.of());
        when(agentRepository.countByContainedTrue()).thenReturn(0L);
        when(agentRepository.findAll()).thenReturn(List.of());
        when(alertRepository.countByStatus(any())).thenReturn(0L);
        when(alertRepository.findTop100ByOrderByCreatedAtDesc()).thenReturn(List.of());
        Map<String, Object> result = service.syncLive("auto");
        assertTrue(result.containsKey("crowdstrike"));
        assertTrue(result.containsKey("defender"));
        @SuppressWarnings("unchecked")
        Map<String, Object> cs = (Map<String, Object>) result.get("crowdstrike");
        assertEquals("skipped", cs.get("mode"));
    }

    @Test
    void containDryRunDoesNotPersist() {
        UUID id = UUID.randomUUID();
        EdrAgentEntity agent = new EdrAgentEntity();
        agent.setId(id);
        agent.setHostname("h1");
        agent.setProvider("xdr");
        when(agentRepository.findById(id)).thenReturn(Optional.of(agent));
        Map<String, Object> result = service.contain(id,
                Map.of("confirmAction", true, "reason", "dry-check", "dryRun", true));
        assertEquals("dry-run", result.get("mode"));
        assertTrue((Boolean) result.get("accepted"));
        verify(agentRepository, never()).save(any());
    }

    @Test
    void containRequiresConfirmation() {
        UUID id = UUID.randomUUID();
        assertThrows(IllegalArgumentException.class, () ->
                service.contain(id, Map.of("reason", "x")));
    }

    @Test
    void containUnknownAgentFails() {
        UUID id = UUID.randomUUID();
        when(agentRepository.findById(id)).thenReturn(Optional.empty());
        assertThrows(IllegalArgumentException.class, () ->
                service.contain(id, Map.of("confirmAction", true, "reason", "missing-agent", "dryRun", true)));
    }

    @Test
    void liftDryRunDoesNotPersist() {
        UUID id = UUID.randomUUID();
        EdrAgentEntity agent = new EdrAgentEntity();
        agent.setId(id);
        agent.setHostname("h1");
        agent.setProvider("xdr");
        agent.setContained(true);
        when(agentRepository.findById(id)).thenReturn(Optional.of(agent));
        Map<String, Object> result = service.liftContain(id,
                Map.of("confirmAction", true, "reason", "dry-lift", "dryRun", true));
        assertEquals("dry-run", result.get("mode"));
        assertTrue(agent.isContained());
        verify(agentRepository, never()).save(any());
    }

    @Test
    void legacyContainDefaultsToDryRun() {
        UUID id = UUID.randomUUID();
        EdrAgentEntity agent = new EdrAgentEntity();
        agent.setId(id);
        agent.setHostname("h1");
        agent.setProvider("xdr");
        when(agentRepository.findById(id)).thenReturn(Optional.of(agent));
        Map<String, Object> result = service.contain(id);
        assertEquals("dry-run", result.get("mode"));
        verify(agentRepository, never()).save(any());
    }

    @Test
    void ingestBlankPayloadYieldsZeroUpserts() {
        Map<String, Object> result = service.ingestJson("", "crowdstrike");
        assertEquals(0, ((Number) result.get("agentsUpserted")).intValue());
        assertEquals(0, ((Number) result.get("alertsCreated")).intValue());
    }

    @Test
    void triageUnknownAlertFails() {
        UUID id = UUID.randomUUID();
        when(alertRepository.findById(id)).thenReturn(Optional.empty());
        assertThrows(IllegalArgumentException.class, () -> service.triage(id, "closed"));
    }
}
