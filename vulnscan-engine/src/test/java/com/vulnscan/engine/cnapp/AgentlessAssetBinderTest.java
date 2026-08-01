package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AgentlessAssetBinderTest {

    @Mock CloudAssetRepository assetRepository;
    @InjectMocks AgentlessAssetBinder binder;

    @Test
    void parsesEc2InstanceIdFromArn() {
        CloudAssetEntity ec2 = new CloudAssetEntity();
        ec2.setId(UUID.randomUUID());
        ec2.setProvider("aws");
        ec2.setAssetType("ec2");
        ec2.setExternalId("i-0123456789abcdef0");
        ec2.setName("i-0123456789abcdef0");
        when(assetRepository.findByTenantIdAndProviderAndExternalId(eq(TenantScope.UNSCOPED), eq("aws"), anyString()))
                .thenReturn(Optional.empty());
        when(assetRepository.findByProviderAndExternalId("aws",
                "arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0"))
                .thenReturn(Optional.empty());
        when(assetRepository.findByProviderAndExternalId("aws", "i-0123456789abcdef0"))
                .thenReturn(Optional.of(ec2));

        AgentlessAssetBinder.BindResult r = binder.bind("aws",
                "arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0", false);
        assertNotNull(r);
        assertEquals("ec2-instance-id", r.matchReason());
        assertEquals("i-0123456789abcdef0", r.asset().getExternalId());
    }

    @Test
    void createsStubWhenMissing() {
        when(assetRepository.findByTenantIdAndProviderAndExternalId(eq(TenantScope.UNSCOPED), eq("aws"), anyString()))
                .thenReturn(Optional.empty());
        when(assetRepository.findByProviderAndExternalId(eq("aws"), any())).thenReturn(Optional.empty());
        when(assetRepository.findAll()).thenReturn(List.of());
        when(assetRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        AgentlessAssetBinder.BindResult r = binder.bind("aws", "i-0deadbeefcafe001", true);
        assertNotNull(r);
        assertTrue(r.createdStub());
        ArgumentCaptor<CloudAssetEntity> cap = ArgumentCaptor.forClass(CloudAssetEntity.class);
        verify(assetRepository).save(cap.capture());
        assertEquals(TenantScope.UNSCOPED, cap.getValue().getTenantId());
    }

    @Test
    void stubUsesActiveTenantScope() {
        UUID tenant = UUID.randomUUID();
        when(assetRepository.findByTenantIdAndProviderAndExternalId(eq(tenant), eq("aws"), anyString()))
                .thenReturn(Optional.empty());
        when(assetRepository.findByTenantId(eq(tenant))).thenReturn(List.of());
        when(assetRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        AgentlessAssetBinder.BindResult r = TenantScope.call(tenant,
                () -> binder.bind("aws", "i-0aaaaaaaaaaaa001", true));
        assertNotNull(r);
        assertTrue(r.createdStub());
        ArgumentCaptor<CloudAssetEntity> cap = ArgumentCaptor.forClass(CloudAssetEntity.class);
        verify(assetRepository).save(cap.capture());
        assertEquals(tenant, cap.getValue().getTenantId());
    }

    @Test
    void parseAzureVmAndGcpBucket() {
        assertEquals("vm", AgentlessAssetBinder.parse("azure",
                "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/web1").assetType());
        assertEquals("gcs", AgentlessAssetBinder.parse("gcp",
                "//storage.googleapis.com/projects/_/buckets/my-pii-bucket").assetType());
    }

    @Test
    void parsesEcrDigestAsCanonicalExternalId() {
        var p = AgentlessAssetBinder.parse("aws",
                "123456789012.dkr.ecr.us-west-2.amazonaws.com/app@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        assertEquals("container-image", p.assetType());
        assertEquals("sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", p.externalId());
        assertEquals("ecr-digest", p.reason());
    }
}
