package com.vulnscan.engine.ciem;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.external.ProcessRunner;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CiemServiceTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock ProcessRunner processRunner;

    @Test
    void detectsWildcardIamFromInventory() {
        CloudAssetEntity role = new CloudAssetEntity();
        role.setId(UUID.randomUUID());
        role.setProvider("aws");
        role.setAssetType("iam-role");
        role.setExternalId("AdminRole");
        role.setName("AdminRole");
        role.setMetadataJson("{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}");
        when(assetRepository.findAll()).thenReturn(List.of(role));
        when(processRunner.commandExists("aws")).thenReturn(false);

        List<FindingDraft> findings = new CiemService(assetRepository, processRunner).assess("aws", "");
        assertTrue(findings.stream().anyMatch(f ->
                f.getSubCategory() != null && f.getSubCategory().contains("IAM")));
    }
}
