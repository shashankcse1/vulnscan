package com.vulnscan.engine.sla;

import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.webhook.WebhookService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class FindingSlaServiceTest {

    @Mock FindingRepository findingRepository;
    @Mock WebhookService webhookService;

    @Test
    void kevPublicGetsAcceleratedDueDate() {
        FindingSlaService svc = new FindingSlaService(findingRepository, webhookService);
        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setSeverity(Severity.CRITICAL);
        f.setExposure(Exposure.PUBLIC);
        f.setKev(true);
        f.setStatus(FindingStatus.OPEN);
        f.setFirstSeen(Instant.now());
        svc.apply(f, new FindingDraft().setKev(true));
        assertNotNull(f.getSlaDueAt());
        assertTrue(f.getSlaDueAt().isBefore(Instant.now().plus(5, ChronoUnit.DAYS)));
    }

    @Test
    void dashboardReportsStructure() {
        when(findingRepository.findTop200ByOrderByRiskScoreDesc()).thenReturn(List.of());
        FindingSlaService svc = new FindingSlaService(findingRepository, webhookService);
        assertTrue(svc.dashboard().containsKey("policy"));
    }
}
