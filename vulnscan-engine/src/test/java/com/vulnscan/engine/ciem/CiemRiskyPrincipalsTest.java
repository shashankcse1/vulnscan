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
class CiemRiskyPrincipalsTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock CloudAssetEdgeRepository edgeRepository;
    @InjectMocks CiemEntitlementService service;

    @Test
    void ranksAdminRoleAboveReader() {
        CloudAssetEntity admin = new CloudAssetEntity();
        admin.setId(UUID.randomUUID());
        admin.setProvider("aws");
        admin.setAssetType("iam-role");
        admin.setName("AdminRole");
        admin.setExternalId("arn:aws:iam::1:role/AdminRole");
        admin.setMetadataJson("{\"PolicyDocument\":{\"Statement\":[{\"Action\":\"*\",\"Resource\":\"*\"}]},"
                + "\"AdministratorAccess\":true}");
        CloudAssetEntity reader = new CloudAssetEntity();
        reader.setId(UUID.randomUUID());
        reader.setProvider("aws");
        reader.setAssetType("iam-role");
        reader.setName("ReadOnly");
        reader.setExternalId("arn:aws:iam::1:role/ReadOnly");
        reader.setMetadataJson("{\"PolicyDocument\":{\"Statement\":[{\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::b/*\"}]}}");
        when(assetRepository.findAll()).thenReturn(List.of(admin, reader));
        when(edgeRepository.findAll()).thenReturn(List.of());

        Map<String, Object> res = service.riskyPrincipals(10);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> principals = (List<Map<String, Object>>) res.get("principals");
        assertEquals(2, principals.size());
        assertEquals("AdminRole", principals.get(0).get("principal"));
        assertTrue(((Number) principals.get(0).get("riskScore")).intValue()
                >= ((Number) principals.get(1).get("riskScore")).intValue());
        assertTrue(Boolean.TRUE.equals(principals.get(0).get("adminEquivalent")));
    }
}
