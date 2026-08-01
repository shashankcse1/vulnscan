package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.spi.FindingDraft;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class DspmServiceTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock DspmClassificationService classificationService;

    @Test
    void flagsPublicSensitiveBucket() {
        CloudAssetEntity s3 = new CloudAssetEntity();
        s3.setId(UUID.randomUUID());
        s3.setProvider("aws");
        s3.setAssetType("s3");
        s3.setExternalId("customer-pii-backup");
        s3.setName("customer-pii-backup");
        s3.setPublicExposure(true);
        s3.setMetadataJson("{\"AllowBlobPublicAccess\":true}");
        when(assetRepository.findAll()).thenReturn(List.of(s3));
        when(classificationService.importClassifications(anyString(), any())).thenReturn(List.of());

        List<FindingDraft> findings = new DspmService(assetRepository, classificationService).assess("aws");
        assertTrue(findings.stream().anyMatch(f ->
                f.getSubCategory() != null && f.getSubCategory().startsWith("DSPM")));
    }
}
