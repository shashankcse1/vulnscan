package com.vulnscan.engine.runtime;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrSyncedAssetEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrSyncedAssetRepository;
import com.vulnscan.engine.audit.AuditService;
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
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class RuntimeIngestServiceTest {

    @Mock EdrSyncedAssetRepository syncedAssetRepository;
    @Mock CloudAssetRepository assetRepository;
    @Mock AuditService auditService;
    @InjectMocks RuntimeIngestService service;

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
}
