package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.entity.ScheduleEntity;
import com.vulnscan.engine.compliance.ContinuousEuComplianceService;
import com.vulnscan.engine.edr.ContinuousEdrService;
import com.vulnscan.engine.sbom.ContinuousSbomService;
import com.vulnscan.engine.schedule.ScheduleService;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class ContinuousCnappServiceTest {

    private ScheduleService scheduleServiceWith(List<ScheduleEntity> existing) {
        ScheduleService scheduleService = mock(ScheduleService.class);
        when(scheduleService.list()).thenReturn(existing);
        when(scheduleService.create(anyString(), any(ScanTargetType.class), anyString(), anyMap()))
                .thenAnswer(inv -> {
                    ScheduleEntity e = new ScheduleEntity();
                    e.setId(UUID.randomUUID());
                    e.setCron(inv.getArgument(0));
                    e.setTargetType(inv.getArgument(1));
                    e.setTarget(inv.getArgument(2));
                    return e;
                });
        return scheduleService;
    }

    private static ScheduleEntity ownedSchedule(ScanTargetType type, String target, String cron) {
        ScheduleEntity e = new ScheduleEntity();
        e.setId(UUID.randomUUID());
        e.setTargetType(type);
        e.setTarget(target);
        e.setCron(cron);
        e.setOptionsJson("{\"ownedTarget\":\"true\"}");
        return e;
    }

    private ContinuousCnappService service(ScheduleService scheduleService) {
        return new ContinuousCnappService(scheduleService,
                mock(ContinuousEdrService.class), mock(ContinuousSbomService.class),
                mock(ContinuousDetectService.class), mock(ContinuousEuComplianceService.class));
    }

    @Test
    void bootstrapFromArmsCloudAndK8sPipelineWhenCloudEnvSet() {
        ScheduleService scheduleService = scheduleServiceWith(List.of());
        ContinuousCnappService service = service(scheduleService);

        service.bootstrapFrom(Map.of("VULNSCAN_CONTINUOUS_CLOUD", "aws:us-east-1"));

        verify(scheduleService).create(anyString(), eq(ScanTargetType.CLOUD_INVENTORY), eq("aws:us-east-1"), anyMap());
        verify(scheduleService).create(anyString(), eq(ScanTargetType.AGENTLESS), eq("aws:us-east-1"), anyMap());
        verify(scheduleService).create(anyString(), eq(ScanTargetType.IMAGE_AGENTLESS), eq("aws:us-east-1"), anyMap());
        verify(scheduleService).create(anyString(), eq(ScanTargetType.SNAPSHOT_AGENTLESS), eq("aws:us-east-1"), anyMap());
        verify(scheduleService).create(anyString(), eq(ScanTargetType.DSPM), eq("aws:us-east-1"), anyMap());
        verify(scheduleService).create(anyString(), eq(ScanTargetType.CIEM), eq("aws:us-east-1"), anyMap());
        // K8s defaults to "current" once cloud target is armed and VULNSCAN_CONTINUOUS_K8S is unset.
        verify(scheduleService).create(anyString(), eq(ScanTargetType.KUBERNETES), eq("current"), anyMap());
    }

    @Test
    void bootstrapFromArmsIacCloudZtAndAgentGapIndependently() {
        ScheduleService scheduleService = scheduleServiceWith(List.of());
        ContinuousCnappService service = service(scheduleService);

        service.bootstrapFrom(Map.of(
                "VULNSCAN_CONTINUOUS_IAC", "/repo",
                "VULNSCAN_CONTINUOUS_CLOUD_ZT", "aws",
                "VULNSCAN_CONTINUOUS_AGENT_GAP", "current"
        ));

        verify(scheduleService).create(anyString(), eq(ScanTargetType.IAC), eq("/repo"), anyMap());
        verify(scheduleService).create(anyString(), eq(ScanTargetType.CLOUD_ZT), eq("aws"), anyMap());
        verify(scheduleService).create(anyString(), eq(ScanTargetType.AGENT_GAP), eq("current"), anyMap());
        verify(scheduleService, never()).create(anyString(), eq(ScanTargetType.CLOUD_INVENTORY), anyString(), anyMap());
    }

    @Test
    void bootstrapFromSkipsEverythingWhenEnvEmpty() {
        ScheduleService scheduleService = scheduleServiceWith(List.of());
        ContinuousCnappService service = service(scheduleService);

        service.bootstrapFrom(Map.of());

        verify(scheduleService, never()).create(anyString(), any(ScanTargetType.class), anyString(), anyMap());
    }

    @Test
    void bootstrapFromSkipsAlreadyArmedSchedules() {
        ScheduleEntity existing = new ScheduleEntity();
        existing.setId(UUID.randomUUID());
        existing.setTargetType(ScanTargetType.CLOUD_INVENTORY);
        existing.setTarget("aws:us-east-1");
        ScheduleService scheduleService = scheduleServiceWith(List.of(existing));
        ContinuousCnappService service = service(scheduleService);

        service.bootstrapFrom(Map.of("VULNSCAN_CONTINUOUS_CLOUD", "aws:us-east-1"));

        verify(scheduleService, never()).create(anyString(), eq(ScanTargetType.CLOUD_INVENTORY), anyString(), anyMap());
        // Other pipeline schedules for the same target are still armed.
        verify(scheduleService).create(anyString(), eq(ScanTargetType.AGENTLESS), eq("aws:us-east-1"), anyMap());
    }

    @Test
    void statusReportsArmedAndUnarmedEnvVars() {
        ScheduleService scheduleService = scheduleServiceWith(List.of());
        ContinuousCnappService service = service(scheduleService);

        Map<String, Object> status = service.status();

        assertTrue(status.containsKey("cron"));
        assertTrue(status.containsKey("envVars"));
        assertTrue(status.containsKey("scheduleCount"));
        assertFalse(((Map<?, ?>) status.get("envVars")).isEmpty());
    }

    @Test
    void statusReportsEdrAndSbomArmedFlagsFromTheirOwnServices() {
        ScheduleService scheduleService = scheduleServiceWith(List.of());
        ContinuousEdrService edr = mock(ContinuousEdrService.class);
        ContinuousSbomService sbom = mock(ContinuousSbomService.class);
        when(edr.isArmed()).thenReturn(true);
        when(sbom.isArmed()).thenReturn(false);
        ContinuousDetectService detect = mock(ContinuousDetectService.class);
        when(detect.isArmed()).thenReturn(true);
        when(detect.status()).thenReturn(Map.of("armed", true));
        ContinuousEuComplianceService eu = mock(ContinuousEuComplianceService.class);
        when(eu.isArmed()).thenReturn(false);
        ContinuousCnappService service = new ContinuousCnappService(scheduleService, edr, sbom, detect, eu);

        Map<String, Object> status = service.status();

        @SuppressWarnings("unchecked")
        Map<String, Object> envVars = (Map<String, Object>) status.get("envVars");
        assertTrue(envVars.containsKey("VULNSCAN_CONTINUOUS_EDR"));
        assertTrue(envVars.containsKey("VULNSCAN_CONTINUOUS_SBOM"));
        assertTrue(envVars.containsKey("VULNSCAN_CONTINUOUS_DETECT"));
        @SuppressWarnings("unchecked")
        Map<String, Object> edrEntry = (Map<String, Object>) envVars.get("VULNSCAN_CONTINUOUS_EDR");
        @SuppressWarnings("unchecked")
        Map<String, Object> sbomEntry = (Map<String, Object>) envVars.get("VULNSCAN_CONTINUOUS_SBOM");
        @SuppressWarnings("unchecked")
        Map<String, Object> detectEntry = (Map<String, Object>) envVars.get("VULNSCAN_CONTINUOUS_DETECT");
        assertEquals(Boolean.TRUE, edrEntry.get("armed"));
        assertEquals(Boolean.FALSE, sbomEntry.get("armed"));
        assertEquals(Boolean.TRUE, detectEntry.get("armed"));
    }

    @Test
    void statusListsOwnedContinuousSchedulesButNotUnrelatedOnes() {
        ScheduleEntity owned = ownedSchedule(ScanTargetType.AGENTLESS, "aws:us-east-1", "0 */6 * * *");
        ScheduleEntity manual = new ScheduleEntity();
        manual.setId(UUID.randomUUID());
        manual.setTargetType(ScanTargetType.CODE);
        manual.setTarget("/repo");
        manual.setCron("0 0 * * *");
        manual.setOptionsJson("{}");
        ScheduleService scheduleService = scheduleServiceWith(List.of(owned, manual));
        ContinuousCnappService service = service(scheduleService);

        Map<String, Object> status = service.status();

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> schedules = (List<Map<String, Object>>) status.get("schedules");
        assertEquals(1, schedules.size());
        Map<String, Object> summary = schedules.get(0);
        assertEquals(owned.getId().toString(), summary.get("id"));
        assertEquals("0 */6 * * *", summary.get("cron"));
        assertEquals("AGENTLESS", summary.get("targetType"));
        assertEquals("aws:us-east-1", summary.get("target"));
    }
}
