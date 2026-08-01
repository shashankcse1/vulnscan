package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CompliancePackServiceTest {

    @Mock FindingRepository findingRepository;
    @Mock CloudAssetRepository assetRepository;

    @Test
    void evaluatesCisAwsAgainstFindings() {
        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setTitle("Open security group allows 0.0.0.0/0");
        f.setSeverity(Severity.HIGH);
        f.setSubCategory("OPEN_SG");
        f.setLocation("sg-1");
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of(f));
        when(assetRepository.findAll()).thenReturn(List.of());

        CompliancePackService svc = new CompliancePackService(findingRepository, assetRepository);
        Map<String, Object> pack = svc.evaluate("cis-aws-foundations");
        assertEquals("cis-aws-foundations", pack.get("id"));
        assertTrue(((Number) pack.get("failed")).intValue() >= 1);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> controls = (List<Map<String, Object>>) pack.get("controls");
        assertTrue(controls.stream().anyMatch(c -> "FAIL".equals(c.get("status"))));
    }

    @Test
    void failsControlFromInventoryAssetMatch() {
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of());
        CloudAssetEntity s3 = new CloudAssetEntity();
        s3.setId(UUID.randomUUID());
        s3.setProvider("aws");
        s3.setAssetType("s3");
        s3.setName("open-bucket");
        s3.setExternalId("open-bucket");
        s3.setPublicExposure(true);
        when(assetRepository.findAll()).thenReturn(List.of(s3));

        CompliancePackService svc = new CompliancePackService(findingRepository, assetRepository);
        Map<String, Object> pack = svc.evaluate("cis-aws-foundations");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> controls = (List<Map<String, Object>>) pack.get("controls");
        assertTrue(controls.stream().anyMatch(c ->
                "CIS-2.1.5".equals(c.get("id")) && "FAIL".equals(c.get("status"))
                        && "inventory".equals(c.get("evidenceSource"))));
    }
}
