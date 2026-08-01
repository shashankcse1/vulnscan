package com.vulnscan.engine.inventory;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.external.ProcessRunner;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CloudAssetTenantUpsertTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @Mock ProcessRunner processRunner;

    @Test
    void sameExternalIdSeparatePerTenant() {
        CloudInventoryService service = new CloudInventoryService(assetRepository, edgeRepository, processRunner);
        UUID tenantA = UUID.randomUUID();
        UUID tenantB = UUID.randomUUID();
        when(assetRepository.findByTenantIdAndProviderAndExternalId(eq(tenantA), eq("aws"), eq("i-1")))
                .thenReturn(Optional.empty());
        when(assetRepository.findByTenantIdAndProviderAndExternalId(eq(tenantB), eq("aws"), eq("i-1")))
                .thenReturn(Optional.empty());
        when(assetRepository.save(any())).thenAnswer(inv -> {
            CloudAssetEntity e = inv.getArgument(0);
            if (e.getId() == null) e.setId(UUID.randomUUID());
            return e;
        });

        UUID idA = service.upsertAsset(tenantA, "aws", "ec2", "i-1", "a");
        UUID idB = service.upsertAsset(tenantB, "aws", "ec2", "i-1", "b");
        assertNotEquals(idA, idB);

        ArgumentCaptor<CloudAssetEntity> cap = ArgumentCaptor.forClass(CloudAssetEntity.class);
        verify(assetRepository, org.mockito.Mockito.times(2)).save(cap.capture());
        assertEquals(tenantA, cap.getAllValues().get(0).getTenantId());
        assertEquals(tenantB, cap.getAllValues().get(1).getTenantId());
    }

    @Test
    void nullTenantUsesUnscopedSentinel() {
        CloudInventoryService service = new CloudInventoryService(assetRepository, edgeRepository, processRunner);
        when(assetRepository.findByTenantIdAndProviderAndExternalId(eq(TenantScope.UNSCOPED), eq("aws"), eq("i-2")))
                .thenReturn(Optional.empty());
        when(assetRepository.save(any())).thenAnswer(inv -> {
            CloudAssetEntity e = inv.getArgument(0);
            if (e.getId() == null) e.setId(UUID.randomUUID());
            return e;
        });
        service.upsertAsset(null, "aws", "ec2", "i-2", "n");
        ArgumentCaptor<CloudAssetEntity> cap = ArgumentCaptor.forClass(CloudAssetEntity.class);
        verify(assetRepository).save(cap.capture());
        assertEquals(TenantScope.UNSCOPED, cap.getValue().getTenantId());
    }
}
