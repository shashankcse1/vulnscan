package com.vulnscan.engine.ciem;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CiemEntitlementServiceTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @InjectMocks CiemEntitlementService service;

    @Test
    void extractsWildcardEntitlements() {
        CloudAssetEntity role = new CloudAssetEntity();
        role.setId(UUID.randomUUID());
        role.setProvider("aws");
        role.setAssetType("iam-role");
        role.setName("AdminRole");
        role.setExternalId("arn:aws:iam::1:role/AdminRole");
        role.setMetadataJson("{\"AttachedPolicies\":[{\"PolicyName\":\"AdministratorAccess\"}],"
                + "\"InlinePolicySample\":{\"Statement\":[{\"Action\":\"*\",\"Resource\":\"*\"}]}}");
        when(assetRepository.findAll()).thenReturn(List.of(role));
        when(edgeRepository.findAll()).thenReturn(List.of());

        Map<String, Object> res = service.entitlements("AdminRole");
        assertEquals(true, res.get("found"));
        assertEquals(true, res.get("adminEquivalent"));
        assertTrue(((Number) res.get("entitlementCount")).intValue() >= 1);
    }

    @Test
    void extractsAzureRoleScopeEntitlement() {
        CloudAssetEntity p = new CloudAssetEntity();
        p.setId(UUID.randomUUID());
        p.setProvider("azure");
        p.setAssetType("entra-principal");
        p.setName("alice@contoso.com");
        p.setExternalId("principal-1");
        p.setAccountId("/subscriptions/sub");
        p.setMetadataJson("{\"roleDefinitionName\":\"Owner\",\"scope\":\"/subscriptions/sub\",\"principalName\":\"alice@contoso.com\"}");
        when(assetRepository.findAll()).thenReturn(List.of(p));
        when(edgeRepository.findAll()).thenReturn(List.of());

        Map<String, Object> res = service.entitlements("alice@contoso.com");
        assertEquals(true, res.get("found"));
        assertEquals(true, res.get("adminEquivalent"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> ents = (List<Map<String, Object>>) res.get("entitlements");
        assertTrue(ents.stream().anyMatch(e -> String.valueOf(e.get("action")).contains("Owner")));
    }
}
