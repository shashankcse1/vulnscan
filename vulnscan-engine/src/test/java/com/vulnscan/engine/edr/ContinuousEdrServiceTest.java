package com.vulnscan.engine.edr;

import com.vulnscan.engine.audit.AuditService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ContinuousEdrServiceTest {

    @Mock EdrDeepConsoleService deep;
    @Mock AuditService audit;

    @Test
    void propertyArmsService() {
        ContinuousEdrService svc = new ContinuousEdrService(deep, audit);
        ReflectionTestUtils.setField(svc, "continuousEdrProperty", "auto");
        svc.bootstrap();
        assertTrue(svc.isArmed());
    }

    @Test
    void blankLeavesDisarmedAndTickNoops() {
        ContinuousEdrService svc = new ContinuousEdrService(deep, audit);
        ReflectionTestUtils.setField(svc, "continuousEdrProperty", "");
        svc.bootstrap();
        assertFalse(svc.isArmed());
        svc.tick();
        verify(deep, never()).syncDeep(anyString());
    }

    @Test
    void tickCallsSyncWhenArmed() {
        ContinuousEdrService svc = new ContinuousEdrService(deep, audit);
        svc.armForTests("crowdstrike");
        when(deep.syncDeep("crowdstrike")).thenReturn(Map.of("summary", "ok"));
        svc.tick();
        verify(deep).syncDeep("crowdstrike");
    }
}
