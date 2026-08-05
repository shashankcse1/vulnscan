package com.vulnscan.engine.runtime;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrSyncedAssetEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrSyncedAssetRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.external.FalcoCatalogSyncService;
import com.vulnscan.engine.external.OsqueryCatalogSyncService;
import com.vulnscan.engine.external.WazuhCatalogSyncService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class RuntimeIngestServiceTest {

    @Mock EdrSyncedAssetRepository syncedAssetRepository;
    @Mock CloudAssetRepository assetRepository;
    @Mock AuditService auditService;
    @Mock FalcoCatalogSyncService falcoCatalogSync;
    @Mock OsqueryCatalogSyncService osqueryCatalogSync;
    @Mock WazuhCatalogSyncService wazuhCatalogSync;
    @InjectMocks RuntimeIngestService service;

    @BeforeEach
    void catalogDefaults() {
        lenient().when(falcoCatalogSync.lookup(anyString(), nullable(String.class)))
                .thenReturn(Map.of("found", false));
        lenient().when(osqueryCatalogSync.lookup(anyString(), nullable(String.class)))
                .thenReturn(Map.of("found", false));
        lenient().when(wazuhCatalogSync.lookup(anyString(), nullable(String.class)))
                .thenReturn(Map.of("found", false));
    }

    @Test
    void ingestsFalcoAndCorrelatesPublicHost() {
        CloudAssetEntity web = new CloudAssetEntity();
        web.setId(UUID.randomUUID());
        web.setName("web-public");
        web.setAssetType("ec2");
        web.setPublicExposure(true);
        when(assetRepository.findAll()).thenReturn(List.of(web));
        when(syncedAssetRepository.findByProviderAndKindAndExternalId(anyString(), anyString(), anyString()))
                .thenReturn(Optional.empty());
        when(syncedAssetRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        Map<String, Object> res = service.ingestFalco(Map.of("events", List.of(
                Map.of("uuid", "f1", "rule", "shell", "priority", "Critical",
                        "hostname", "web-public", "output", "bash")
        )));
        assertEquals(1, res.get("ingested"));
        assertEquals(1, res.get("criticalOrHigh"));
        assertTrue(((Number) res.get("correlatedHosts")).intValue() >= 1);

        ArgumentCaptor<EdrSyncedAssetEntity> cap = ArgumentCaptor.forClass(EdrSyncedAssetEntity.class);
        verify(syncedAssetRepository, atLeastOnce()).save(cap.capture());
        assertEquals("falco", cap.getValue().getKind());
        assertEquals("opensource", cap.getValue().getProvider());
    }

    @Test
    void ingestsWazuhAndCatalogEnriches() {
        when(wazuhCatalogSync.lookup(anyString(), nullable(String.class))).thenReturn(Map.of(
                "found", true,
                "items", List.of(Map.of("severity", "CRITICAL", "mitre", "TA0006", "title", "auth fail"))
        ));
        when(syncedAssetRepository.findByProviderAndKindAndExternalId(anyString(), anyString(), anyString()))
                .thenReturn(Optional.empty());
        when(syncedAssetRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(assetRepository.findAll()).thenReturn(List.of());

        Map<String, Object> res = service.ingestWazuh(Map.of("alerts", List.of(
                Map.of("id", "w1",
                        "agent", Map.of("name", "edge-1"),
                        "rule", Map.of("id", "5710", "description", "sshd fail", "level", "5"),
                        "full_log", "Failed password")
        )));
        assertEquals(1, res.get("ingested"));
        assertEquals(1, res.get("criticalOrHigh"));
        assertEquals(1, res.get("catalogHits"));
    }
}
