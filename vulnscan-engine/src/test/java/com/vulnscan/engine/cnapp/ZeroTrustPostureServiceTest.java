package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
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
class ZeroTrustPostureServiceTest {

    @Mock FindingRepository findingRepository;
    @InjectMocks ZeroTrustPostureService service;

    @Test
    void aggregatesOpenZeroTrustGaps() {
        FindingEntity gap = new FindingEntity();
        gap.setId(UUID.randomUUID());
        gap.setCategory(FindingCategory.ZERO_TRUST);
        gap.setSubCategory("ZT_GATEWAY");
        gap.setSeverity(Severity.HIGH);
        gap.setStatus(FindingStatus.OPEN);
        gap.setTitle("HTTPRoute without auth");
        gap.setRiskScore(70);

        FindingEntity other = new FindingEntity();
        other.setId(UUID.randomUUID());
        other.setCategory(FindingCategory.SECRET);
        other.setStatus(FindingStatus.OPEN);

        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of(gap, other));

        Map<String, Object> summary = service.summary(null);
        assertEquals(1, ((Number) summary.get("openGaps")).intValue());
        assertTrue(((Map<?, ?>) summary.get("byControl")).containsKey("Gateway API"));
        assertEquals("Gateway API", ZeroTrustPostureService.controlClass("ZT_GATEWAY"));
    }
}
