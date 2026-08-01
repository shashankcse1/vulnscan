package com.vulnscan.engine.inventory;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.external.ProcessRunner;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CloudInventoryServiceTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @Mock ProcessRunner processRunner;

    CloudInventoryService service;

    @BeforeEach
    void setUp() {
        service = new CloudInventoryService(assetRepository, edgeRepository, processRunner);
        lenient().when(assetRepository.findByProviderAndExternalId(anyString(), anyString()))
                .thenReturn(Optional.empty());
        lenient().when(assetRepository.findByTenantIdAndProviderAndExternalId(any(), anyString(), anyString()))
                .thenReturn(Optional.empty());
        lenient().when(assetRepository.save(any())).thenAnswer(inv -> {
            CloudAssetEntity e = inv.getArgument(0);
            if (e.getId() == null) e.setId(UUID.randomUUID());
            return e;
        });
        lenient().when(edgeRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        lenient().when(assetRepository.findAll()).thenReturn(List.of());
        lenient().when(edgeRepository.findAll()).thenReturn(List.of());
        lenient().when(assetRepository.countByPublicExposureTrue()).thenReturn(0L);
    }

    @Test
    void rejectsBadTarget() {
        assertThrows(IllegalArgumentException.class, () -> service.inventory("file:///tmp", ""));
    }

    @Test
    void awsWithoutCliEmitsRealInfoFinding() {
        when(processRunner.commandExists("aws")).thenReturn(false);
        List<FindingDraft> findings = service.inventory("aws:us-east-1", "");
        assertFalse(findings.isEmpty());
        assertTrue(findings.stream().anyMatch(f -> f.getTitle().toLowerCase().contains("aws cli")));
    }

    @Test
    void graphReturnsStructure() {
        Map<String, Object> g = service.graph();
        assertTrue(g.containsKey("assetCount"));
        assertTrue(g.containsKey("edges"));
        assertTrue(g.containsKey("assets"));
    }
}
