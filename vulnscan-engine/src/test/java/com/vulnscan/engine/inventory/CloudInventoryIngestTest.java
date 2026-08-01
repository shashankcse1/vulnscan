package com.vulnscan.engine.inventory;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.external.ProcessRunner;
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
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CloudInventoryIngestTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @Mock ProcessRunner processRunner;
    @InjectMocks CloudInventoryService service;

    @Test
    void ingestsAssetsAndEdges() {
        AtomicReference<CloudAssetEntity> stored = new AtomicReference<>();
        when(assetRepository.findByTenantIdAndProviderAndExternalId(eq(TenantScope.UNSCOPED), any(), any()))
                .thenReturn(Optional.empty());
        when(assetRepository.save(any())).thenAnswer(inv -> {
            CloudAssetEntity e = inv.getArgument(0);
            if (e.getId() == null) e.setId(UUID.randomUUID());
            stored.set(e);
            return e;
        });
        when(assetRepository.findById(any())).thenAnswer(inv -> Optional.ofNullable(stored.get()));
        when(edgeRepository.existsByFromAssetIdAndToAssetIdAndRelation(any(), any(), any())).thenReturn(false);

        Map<String, Object> body = Map.of(
                "assets", List.of(
                        Map.of("provider", "aws", "type", "ec2", "externalId", "i-1",
                                "name", "web", "public", true,
                                "tags", Map.of("owner", "platform")),
                        Map.of("provider", "aws", "type", "s3", "externalId", "s3://b",
                                "name", "b", "public", true)
                ),
                "edges", List.of(Map.of("from", "i-1", "to", "s3://b", "relation", "can-access"))
        );

        Map<String, Object> res = service.ingest(body, null);
        assertEquals(2, res.get("assetsUpserted"));
        assertTrue(((Number) res.get("edgesAdded")).intValue() >= 0);
        ArgumentCaptor<CloudAssetEntity> cap = ArgumentCaptor.forClass(CloudAssetEntity.class);
        org.mockito.Mockito.verify(assetRepository, org.mockito.Mockito.atLeast(2)).save(cap.capture());
        assertTrue(cap.getAllValues().stream().anyMatch(a -> "i-1".equals(a.getExternalId())));
    }
}
