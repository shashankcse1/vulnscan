package com.vulnscan.engine.service;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CoverageServiceTest {

    @Mock
    FindingRepository findingRepository;
    @Mock
    ScanJobRepository scanJobRepository;
    @InjectMocks
    CoverageService coverageService;

    @Test
    void codeScanCoverageUnavailable() {
        UUID id = UUID.randomUUID();
        ScanJobEntity job = new ScanJobEntity();
        job.setId(id);
        job.setTargetType(ScanTargetType.CODE);
        when(scanJobRepository.findById(id)).thenReturn(Optional.of(job));
        when(findingRepository.findByScanJobId(id)).thenReturn(List.of());
        Map<String, Object> cov = coverageService.coverage(id);
        assertEquals("unavailable", cov.get("coverageBasis"));
        assertNull(cov.get("nodesCoveredPercent"));
    }

    @Test
    void agentGapComputesPercent() {
        UUID id = UUID.randomUUID();
        ScanJobEntity job = new ScanJobEntity();
        job.setId(id);
        job.setTargetType(ScanTargetType.AGENT_GAP);
        FindingEntity missing = new FindingEntity();
        missing.setCategory(FindingCategory.AGENT_GAP);
        missing.setSubCategory("AGENT_MISSING");
        missing.setSeverity(Severity.CRITICAL);
        FindingEntity missing2 = new FindingEntity();
        missing2.setCategory(FindingCategory.AGENT_GAP);
        missing2.setSubCategory("AGENT_MISSING");
        missing2.setSeverity(Severity.HIGH);
        when(scanJobRepository.findById(id)).thenReturn(Optional.of(job));
        when(findingRepository.findByScanJobId(id)).thenReturn(List.of(missing, missing2));
        Map<String, Object> cov = coverageService.coverage(id);
        assertEquals(0.0, ((Number) cov.get("nodesCoveredPercent")).doubleValue());
    }
}
