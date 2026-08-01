package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEntity;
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
class DspmSummaryTest {

    @Mock CloudAssetRepository assetRepository;
    @Mock DspmClassificationService classificationService;
    @InjectMocks DspmService service;

    @Test
    void summarizesPublicClassifiedBucket() {
        CloudAssetEntity bucket = new CloudAssetEntity();
        bucket.setId(UUID.randomUUID());
        bucket.setProvider("aws");
        bucket.setAssetType("s3");
        bucket.setName("pii-demo");
        bucket.setExternalId("s3://pii-demo");
        bucket.setPublicExposure(true);
        bucket.setTagsJson("{\"classification\":[\"PII\"]}");
        bucket.setMetadataJson("{\"SSEAlgorithm\":\"none\"}");
        when(assetRepository.findAll()).thenReturn(List.of(bucket));

        Map<String, Object> res = service.summary(10, null);
        assertEquals(1, res.get("dataStores"));
        assertEquals(1, res.get("publicData"));
        assertEquals(1, res.get("classified"));
        assertEquals(1, res.get("unencrypted"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> top = (List<Map<String, Object>>) res.get("topAssets");
        assertEquals(1, top.size());
        assertTrue(((Number) top.get(0).get("riskScore")).intValue() >= 60);
    }
}
