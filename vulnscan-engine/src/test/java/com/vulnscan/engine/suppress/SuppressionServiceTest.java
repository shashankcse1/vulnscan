package com.vulnscan.engine.suppress;

import com.vulnscan.core.domain.WaiverReasonCode;
import com.vulnscan.core.entity.SuppressionEntity;
import com.vulnscan.core.repository.SuppressionRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.config.VulnScanProperties;
import com.vulnscan.engine.program.FindingProgramService;
import com.vulnscan.engine.webhook.WebhookService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class SuppressionServiceTest {

    @Mock
    SuppressionRepository repository;
    @Mock
    FindingProgramService findingProgramService;
    @Mock
    WebhookService webhookService;

    SuppressionService service;

    @BeforeEach
    void setUp() {
        service = new SuppressionService(repository, findingProgramService, webhookService, new VulnScanProperties());
    }

    @Test
    void removesMatchingFingerprint() {
        SuppressionEntity s = new SuppressionEntity();
        s.setId(UUID.randomUUID());
        s.setFingerprint("fp-1");
        s.setReason("accepted");
        when(repository.findByFingerprint("fp-1")).thenReturn(Optional.of(s));
        when(repository.findByFingerprint("fp-2")).thenReturn(Optional.empty());

        List<FindingDraft> findings = new ArrayList<>();
        findings.add(new FindingDraft().setTitle("a").setFingerprint("fp-1"));
        findings.add(new FindingDraft().setTitle("b").setFingerprint("fp-2"));
        service.apply(findings);
        assertEquals(1, findings.size());
        assertEquals("fp-2", findings.get(0).getFingerprint());
    }

    @Test
    void expiredSuppressionNotApplied() {
        SuppressionEntity s = new SuppressionEntity();
        s.setFingerprint("fp-x");
        s.setExpiresOn(Instant.now().minusSeconds(60));
        when(repository.findByFingerprint(anyString())).thenReturn(Optional.of(s));
        List<FindingDraft> findings = new ArrayList<>();
        findings.add(new FindingDraft().setFingerprint("fp-x"));
        service.apply(findings);
        assertEquals(1, findings.size());
    }

    @Test
    void acceptedRiskRequiresTicket() {
        assertThrows(IllegalArgumentException.class, () ->
                service.create("fp-a", "board accepted", "ACCEPTED_RISK", null, null, "ciso"));
    }

    @Test
    void deleteByIdAndFingerprint() {
        UUID id = UUID.randomUUID();
        SuppressionEntity s = new SuppressionEntity();
        s.setId(id);
        s.setFingerprint("fp-del");
        when(repository.findById(id)).thenReturn(Optional.of(s));
        when(repository.findByFingerprint("fp-del")).thenReturn(Optional.of(s));
        assertTrue(service.delete(id));
        verify(repository).deleteById(id);
        assertTrue(service.deleteByFingerprint("fp-del"));
        verify(repository).delete(s);
        when(repository.findById(id)).thenReturn(Optional.empty());
        assertFalse(service.delete(id));
    }

    @Test
    void createStoresReasonCode() {
        when(repository.findByFingerprint("fp-b")).thenReturn(Optional.empty());
        when(repository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        SuppressionEntity e = service.create("fp-b", "duplicate of prior", "DUPLICATE", null, null, "analyst");
        assertEquals(WaiverReasonCode.DUPLICATE, e.getReasonCode());
        ArgumentCaptor<SuppressionEntity> cap = ArgumentCaptor.forClass(SuppressionEntity.class);
        verify(repository).save(cap.capture());
        assertEquals(WaiverReasonCode.DUPLICATE, cap.getValue().getReasonCode());
    }
}
