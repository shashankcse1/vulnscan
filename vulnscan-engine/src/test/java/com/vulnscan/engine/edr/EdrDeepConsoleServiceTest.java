package com.vulnscan.engine.edr;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.EdrAgentEntity;
import com.vulnscan.core.entity.EdrAlertEntity;
import com.vulnscan.core.entity.EdrIncidentEntity;
import com.vulnscan.core.entity.EdrSyncedAssetEntity;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.EdrAlertRepository;
import com.vulnscan.core.repository.EdrIncidentRepository;
import com.vulnscan.core.repository.EdrIocRepository;
import com.vulnscan.core.repository.EdrPolicyRepository;
import com.vulnscan.core.repository.EdrSyncedAssetRepository;
import com.vulnscan.core.repository.HostVulnRepository;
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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class EdrDeepConsoleServiceTest {

    @Mock EdrAgentRepository agentRepository;
    @Mock EdrAlertRepository alertRepository;
    @Mock EdrIncidentRepository incidentRepository;
    @Mock EdrIocRepository iocRepository;
    @Mock HostVulnRepository hostVulnRepository;
    @Mock EdrPolicyRepository policyRepository;
    @Mock EdrSyncedAssetRepository syncedAssetRepository;
    @Mock CrowdStrikeApiClient crowdStrikeApi;
    @Mock AuditService auditService;

    EdrDeepConsoleService service;

    @BeforeEach
    void setUp() {
        service = new EdrDeepConsoleService(agentRepository, alertRepository, incidentRepository,
                iocRepository, hostVulnRepository, policyRepository, syncedAssetRepository,
                crowdStrikeApi, auditService);
    }

    @Test
    void groupsIncidentsAndExtractsIocs() {
        EdrAlertEntity a = new EdrAlertEntity();
        a.setId(UUID.randomUUID());
        a.setProvider("crowdstrike");
        a.setTitle("Credential Access");
        a.setSeverity("HIGH");
        a.setHostname("api-host");
        a.setStatus("open");
        a.setDescription("lsass sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa CVE-2024-1234 203.0.113.9");
        when(alertRepository.findByStatusOrderByCreatedAtDesc("open")).thenReturn(List.of(a));
        when(incidentRepository.findByProviderAndExternalId(anyString(), anyString())).thenReturn(Optional.empty());
        when(incidentRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(alertRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(iocRepository.findByProviderAndValue(anyString(), anyString())).thenReturn(Optional.empty());
        when(iocRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        assertTrue(service.groupIncidentsFromAlerts() >= 1);
        assertTrue(service.extractIocsFromAlerts() >= 1);
    }

    @Test
    void rtrAllowlistAndConfirmationEnforced() {
        UUID id = UUID.randomUUID();
        EdrAgentEntity agent = new EdrAgentEntity();
        agent.setId(id);
        agent.setHostname("h1");
        agent.setProvider("xdr");
        when(agentRepository.findById(id)).thenReturn(Optional.of(agent));

        assertThrows(IllegalArgumentException.class, () ->
                service.runRtr(id, "rm -rf /", Map.of("confirmAction", true, "reason", "bad")));
        assertThrows(IllegalArgumentException.class, () ->
                service.runRtr(id, "ps", Map.of("reason", "no-confirm")));

        Map<String, Object> dry = service.runRtr(id, "ps",
                Map.of("confirmAction", true, "reason", "investigation", "dryRun", true));
        assertEquals("dry-run", dry.get("mode"));

        Map<String, Object> ok = service.runRtr(id, "ps",
                Map.of("confirmAction", true, "reason", "investigation", "dryRun", false));
        assertEquals("local", ok.get("mode"));
        assertTrue((Boolean) ok.get("accepted"));
    }

    @Test
    void triageIncident() {
        UUID id = UUID.randomUUID();
        EdrIncidentEntity inc = new EdrIncidentEntity();
        inc.setId(id);
        inc.setStatus("open");
        when(incidentRepository.findById(id)).thenReturn(Optional.of(inc));
        when(incidentRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        assertEquals("closed", service.triageIncident(id, "closed").getStatus());
    }

    @Test
    void syncDeepSkipsVendorsAndGroupsFromIngestedAlerts() {
        EdrAlertEntity a = new EdrAlertEntity();
        a.setId(UUID.randomUUID());
        a.setProvider("crowdstrike");
        a.setTitle("Credential Access");
        a.setSeverity("HIGH");
        a.setHostname("api-host");
        a.setStatus("open");
        a.setDescription("sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc CVE-2024-9999 198.51.100.10");
        when(crowdStrikeApi.configFromEnv()).thenReturn(
                new CrowdStrikeApiClient.Config("https://api.crowdstrike.com", "", ""));
        when(alertRepository.findByStatusOrderByCreatedAtDesc("open")).thenReturn(List.of(a));
        when(incidentRepository.findByProviderAndExternalId(anyString(), anyString())).thenReturn(Optional.empty());
        when(incidentRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(alertRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(iocRepository.findByProviderAndValue(anyString(), anyString())).thenReturn(Optional.empty());
        when(iocRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        stubDeepOverviewCounts();

        Map<String, Object> result = service.syncDeep("auto");
        @SuppressWarnings("unchecked")
        Map<String, Object> cs = (Map<String, Object>) result.get("crowdstrike");
        assertEquals("skipped", cs.get("mode"));
        assertTrue(((Number) result.get("incidentsGrouped")).intValue() >= 1);
        assertTrue(((Number) result.get("iocsExtracted")).intValue() >= 1);
        assertTrue(result.containsKey("overview"));
    }

    @Test
    void syncDeepWithMockedCrowdStrikeUpsertsDeviceAndHostGroup() throws Exception {
        var cfg = new CrowdStrikeApiClient.Config("https://api.crowdstrike.com", "cid", "secret");
        when(crowdStrikeApi.configFromEnv()).thenReturn(cfg);
        ObjectMapper om = new ObjectMapper();
        when(crowdStrikeApi.queryAllIds(any(), anyString(), anyInt(), anyInt())).thenAnswer(inv -> {
            String path = inv.getArgument(1);
            if (path.contains("/devices/queries/devices")) return List.of("dev1");
            if (path.contains("host-groups")) return List.of("hg1");
            return List.of();
        });
        when(crowdStrikeApi.entitiesByIds(any(), anyString(), any(), anyInt())).thenAnswer(inv -> {
            String path = inv.getArgument(1);
            if (path.contains("host-groups")) {
                return List.of(om.readTree("""
                        {"id":"hg1","name":"Prod","group_type":"static"}
                        """));
            }
            if (path.contains("/devices/entities/devices")) {
                return List.of(om.readTree("""
                        {"hostname":"lab-host","device_id":"dev1","status":"normal",
                         "agent_version":"7.0","platform_name":"Linux"}
                        """));
            }
            return List.of();
        });
        when(crowdStrikeApi.get(any(), anyString())).thenReturn(null);
        when(agentRepository.findByProviderAndHostname(anyString(), anyString())).thenReturn(Optional.empty());
        when(agentRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(syncedAssetRepository.findByProviderAndKindAndExternalId(anyString(), anyString(), anyString()))
                .thenReturn(Optional.empty());
        when(syncedAssetRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(alertRepository.findByStatusOrderByCreatedAtDesc("open")).thenReturn(List.of());
        stubDeepOverviewCounts();

        Map<String, Object> result = service.syncDeep("crowdstrike");
        @SuppressWarnings("unchecked")
        Map<String, Object> cs = (Map<String, Object>) result.get("crowdstrike");
        assertEquals("live", cs.get("mode"));
        assertEquals(1, ((Number) cs.get("devices")).intValue());
        assertEquals(1, ((Number) cs.get("hostGroups")).intValue());

        ArgumentCaptor<EdrAgentEntity> agentCap = ArgumentCaptor.forClass(EdrAgentEntity.class);
        verify(agentRepository, atLeastOnce()).save(agentCap.capture());
        assertEquals("lab-host", agentCap.getValue().getHostname());

        ArgumentCaptor<EdrSyncedAssetEntity> assetCap = ArgumentCaptor.forClass(EdrSyncedAssetEntity.class);
        verify(syncedAssetRepository, atLeastOnce()).save(assetCap.capture());
        assertEquals("host-group", assetCap.getValue().getKind());
        assertEquals("Prod", assetCap.getValue().getName());
    }

    @Test
    void coverageCountsAgents() {
        EdrAgentEntity online = new EdrAgentEntity();
        online.setStatus("online");
        online.setPlatform("Linux");
        EdrAgentEntity offline = new EdrAgentEntity();
        offline.setStatus("offline");
        offline.setPlatform("Windows");
        when(agentRepository.findAll()).thenReturn(List.of(online, offline));
        when(syncedAssetRepository.countByKind("host-group")).thenReturn(3L);
        when(syncedAssetRepository.countByKind("sensor-token")).thenReturn(1L);
        when(syncedAssetRepository.countByKind("identity-risk")).thenReturn(0L);
        when(syncedAssetRepository.findByKindOrderByNameAsc(anyString())).thenReturn(List.of());
        Map<String, Object> cov = service.coverage();
        assertEquals(2, cov.get("agents"));
        assertEquals(1L, cov.get("online"));
        assertEquals(1L, cov.get("offline"));
        assertEquals(3L, cov.get("hostGroups"));
    }

    @Test
    void syncedAssetsFiltersByKind() {
        EdrSyncedAssetEntity g = new EdrSyncedAssetEntity();
        g.setKind("host-group");
        g.setName("Prod");
        when(syncedAssetRepository.findByKindOrderByNameAsc("host-group")).thenReturn(List.of(g));
        when(syncedAssetRepository.findAll()).thenReturn(List.of(g));
        assertEquals(1, service.syncedAssets("host-group").size());
        assertEquals(1, service.syncedAssets(null).size());
        assertEquals(1, service.falconAssets("host-group").size()); // deprecated alias
    }

    @Test
    void deepOverviewIncludesCompatKeys() {
        stubDeepOverviewCounts();
        when(syncedAssetRepository.countByKind("user")).thenReturn(2L);
        when(crowdStrikeApi.status()).thenReturn(Map.of("configured", false, "baseUrl", "https://api.crowdstrike.com"));
        Map<String, Object> o = service.deepOverview();
        assertEquals(2L, o.get("edrUsers"));
        assertEquals(2L, o.get("falconUsers"));
        assertTrue(o.containsKey("crowdStrikeApi"));
        assertTrue(o.containsKey("falconApi"));
        assertTrue(o.containsKey("rtrTemplates"));
        assertTrue(o.containsKey("actionsEnabled"));
    }

    @Test
    void runRtrUnknownAgentFails() {
        UUID id = UUID.randomUUID();
        when(agentRepository.findById(id)).thenReturn(Optional.empty());
        assertThrows(IllegalArgumentException.class, () ->
                service.runRtr(id, "ps", Map.of("confirmAction", true, "reason", "missing", "dryRun", true)));
    }

    @Test
    void sensorTokenSyncNeverPersistsRawValue() throws Exception {
        var cfg = new CrowdStrikeApiClient.Config("https://api.crowdstrike.com", "cid", "secret");
        when(crowdStrikeApi.configFromEnv()).thenReturn(cfg);
        ObjectMapper om = new ObjectMapper();
        when(crowdStrikeApi.queryAllIds(any(), anyString(), anyInt(), anyInt())).thenReturn(List.of());
        when(crowdStrikeApi.entitiesByIds(any(), anyString(), any(), anyInt())).thenAnswer(inv -> {
            String path = inv.getArgument(1);
            if (path != null && path.contains("installation-tokens/entities")) {
                return List.of(om.readTree("""
                        {"id":"tok1","label":"ci","status":"active","value":"SUPER-SECRET-TOKEN","expires_timestamp":"2099-01-01"}
                        """));
            }
            return List.of();
        });
        when(crowdStrikeApi.get(any(), anyString())).thenAnswer(inv -> {
            String path = inv.getArgument(1);
            if (path != null && path.contains("installation-tokens/queries")) {
                return om.readTree("{\"resources\":[\"tok1\"]}");
            }
            return null;
        });
        when(syncedAssetRepository.findByProviderAndKindAndExternalId(anyString(), anyString(), anyString()))
                .thenReturn(Optional.empty());
        when(syncedAssetRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(alertRepository.findByStatusOrderByCreatedAtDesc("open")).thenReturn(List.of());
        stubDeepOverviewCounts();

        Map<String, Object> result = service.syncDeep("crowdstrike");
        @SuppressWarnings("unchecked")
        Map<String, Object> cs = (Map<String, Object>) result.get("crowdstrike");
        assertEquals("live", cs.get("mode"), () -> String.valueOf(cs.get("error")));
        assertEquals(1, ((Number) cs.get("sensorTokens")).intValue());

        ArgumentCaptor<EdrSyncedAssetEntity> cap = ArgumentCaptor.forClass(EdrSyncedAssetEntity.class);
        verify(syncedAssetRepository, atLeastOnce()).save(cap.capture());
        EdrSyncedAssetEntity token = cap.getAllValues().stream()
                .filter(a -> "sensor-token".equals(a.getKind()))
                .findFirst()
                .orElseThrow();
        assertFalse(token.getMetadataJson().contains("SUPER-SECRET-TOKEN"));
        assertTrue(token.getMetadataJson().contains("tok1"));
        assertEquals("ci", token.getName());
    }

    private void stubDeepOverviewCounts() {
        when(incidentRepository.countByStatus(anyString())).thenReturn(0L);
        when(incidentRepository.count()).thenReturn(0L);
        when(iocRepository.count()).thenReturn(0L);
        when(hostVulnRepository.count()).thenReturn(0L);
        when(policyRepository.count()).thenReturn(0L);
        when(hostVulnRepository.countBySeverity(anyString())).thenReturn(0L);
        when(syncedAssetRepository.countByKind(anyString())).thenReturn(0L);
        when(syncedAssetRepository.findByKindOrderByNameAsc(anyString())).thenReturn(List.of());
        when(agentRepository.findAll()).thenReturn(List.of());
        when(crowdStrikeApi.status()).thenReturn(Map.of("configured", false));
    }
}
