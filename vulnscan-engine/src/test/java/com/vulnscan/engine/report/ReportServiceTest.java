package com.vulnscan.engine.report;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.core.repository.SbomRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ReportServiceTest {

    @Mock ScanJobRepository scanJobRepository;
    @Mock FindingRepository findingRepository;
    @Mock SbomRepository sbomRepository;
    @InjectMocks ReportService reportService;

    @Test
    void exportsJsonAndSarif() {
        UUID id = UUID.randomUUID();
        ScanJobEntity job = new ScanJobEntity();
        job.setId(id);
        job.setStatus(ScanStatus.COMPLETED);
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget("/tmp/x");
        job.setEnginesUsed("builtin-code@0.1");
        FindingEntity f = new FindingEntity();
        f.setTitle("t");
        f.setSeverity(Severity.HIGH);
        f.setCategory(FindingCategory.SAST);
        f.setRiskScore(70);
        f.setLocation("a.java:1");
        f.setFingerprint("fp");
        when(scanJobRepository.findById(id)).thenReturn(Optional.of(job));
        when(findingRepository.findByScanJobId(id)).thenReturn(List.of(f));

        String json = reportService.report(id, "json");
        assertTrue(json.contains(id.toString()));
        assertTrue(json.contains("\"title\""));

        String sarif = reportService.report(id, "sarif");
        assertTrue(sarif.contains("\"version\" : \"2.1.0\"") || sarif.contains("\"version\": \"2.1.0\""));
        assertTrue(sarif.contains("vulnscan"));

        String csv = reportService.report(id, "csv");
        assertTrue(csv.startsWith("scanId,severity,category,title"));
        assertTrue(csv.contains("HIGH"));
        assertTrue(csv.contains("t"));
    }
}
