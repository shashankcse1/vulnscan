package com.vulnscan.engine.program;

import com.vulnscan.core.domain.WaiverReasonCode;
import com.vulnscan.core.entity.SuppressionEntity;
import com.vulnscan.core.repository.SuppressionRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ExceptionRegisterServiceTest {

    @Mock
    SuppressionRepository repository;
    @InjectMocks
    ExceptionRegisterService service;

    @Test
    void classifiesActiveExpiringExpired() {
        SuppressionEntity active = suppression(WaiverReasonCode.FALSE_POSITIVE, null);
        SuppressionEntity expiring = suppression(WaiverReasonCode.ACCEPTED_RISK, Instant.now().plus(7, ChronoUnit.DAYS));
        SuppressionEntity expired = suppression(WaiverReasonCode.WONT_FIX, Instant.now().minus(1, ChronoUnit.DAYS));
        when(repository.findAll()).thenReturn(List.of(active, expiring, expired));

        Map<String, Object> reg = service.register();
        assertEquals(2, reg.get("active"));
        assertEquals(1, reg.get("expiring14d"));
        assertEquals(1, reg.get("expired"));
        @SuppressWarnings("unchecked")
        Map<String, Long> byCode = (Map<String, Long>) reg.get("byReasonCode");
        assertEquals(1L, byCode.get("ACCEPTED_RISK"));
    }

    private static SuppressionEntity suppression(WaiverReasonCode code, Instant expires) {
        SuppressionEntity s = new SuppressionEntity();
        s.setId(UUID.randomUUID());
        s.setFingerprint("fp-" + code.name());
        s.setReason(code.name());
        s.setReasonCode(code);
        s.setExpiresOn(expires);
        s.setCreatedAt(Instant.now());
        return s;
    }
}
