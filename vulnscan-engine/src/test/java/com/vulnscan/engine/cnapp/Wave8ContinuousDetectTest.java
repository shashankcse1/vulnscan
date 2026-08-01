package com.vulnscan.engine.cnapp;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.webhook.WebhookService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.UUID;

@ExtendWith(MockitoExtension.class)
class Wave8ContinuousDetectTest {

    @Mock DailyDigestService dailyDigestService;
    @Mock DetectPathOpsService detectPathOpsService;
    @Mock WebhookService webhookService;
    @Mock AuditService auditService;
    @Mock AsmHistoryService asmHistoryService;
    @Mock LeadershipDepthService leadershipDepthService;

    @Test
    void runOnceBuildsDigestToxicAndWebhook() {
        when(dailyDigestService.daily(isNull())).thenReturn(Map.of(
                "subject", "Daily digest",
                "postureScore", 72,
                "actions", List.of("Fix toxic KEV", "Assign owners")));
        when(detectPathOpsService.toxicScoreboard(anyInt(), isNull())).thenReturn(Map.of(
                "count", 3,
                "kevPublicOrCritical", 1));
        when(asmHistoryService.capture(isNull())).thenReturn(Map.of("rows", 2, "batchId", "b1"));
        when(asmHistoryService.prune(isNull())).thenReturn(Map.of("deleted", 0L));
        when(leadershipDepthService.snapshotScorecard(nullable(UUID.class))).thenReturn(Map.of(
                "snapshotId", "s1", "compositeScore", 80));
        when(webhookService.notifyDailyDigest(any())).thenReturn(Map.of(
                "event", "digest.daily",
                "delivered", false,
                "configured", false));

        ContinuousDetectService svc = new ContinuousDetectService(
                dailyDigestService, detectPathOpsService, webhookService, auditService,
                asmHistoryService, leadershipDepthService);
        Map<String, Object> out = svc.runOnce(null);

        assertTrue(Boolean.TRUE.equals(out.get("ok")));
        assertEquals(3, out.get("toxicCount"));
        assertEquals(1, out.get("kevPublicOrCritical"));
        assertEquals(2, out.get("asmSnapshotRows"));
        assertEquals(80, out.get("leadershipComposite"));
        @SuppressWarnings("unchecked")
        Map<String, Object> digest = (Map<String, Object>) out.get("digest");
        assertEquals(72, digest.get("postureScore"));
        verify(webhookService).notifyDailyDigest(any());
        verify(asmHistoryService).capture(isNull());
        verify(leadershipDepthService).snapshotScorecard(nullable(UUID.class));
        verify(auditService).record(anyString(), anyString(), anyString(), anyString(), anyString());

        Map<String, Object> status = svc.status();
        assertFalse(Boolean.TRUE.equals(status.get("armed")));
        assertTrue(((Map<?, ?>) status.get("lastRun")).containsKey("ok"));
    }

    @Test
    void tickSkippedWhenDisarmed() {
        ContinuousDetectService svc = new ContinuousDetectService(
                dailyDigestService, detectPathOpsService, webhookService, auditService,
                asmHistoryService, leadershipDepthService);
        svc.tick();
        verify(dailyDigestService, never()).daily(any());
        verify(webhookService, never()).notifyDailyDigest(any());
    }

    @Test
    void armForTestsEnablesTick() {
        when(dailyDigestService.daily(isNull())).thenReturn(Map.of(
                "subject", "t", "postureScore", 50, "actions", List.of()));
        when(detectPathOpsService.toxicScoreboard(anyInt(), isNull())).thenReturn(Map.of(
                "count", 0, "kevPublicOrCritical", 0));
        when(asmHistoryService.capture(isNull())).thenReturn(Map.of("rows", 0, "batchId", "b"));
        when(asmHistoryService.prune(isNull())).thenReturn(Map.of("deleted", 0L));
        when(leadershipDepthService.snapshotScorecard(nullable(UUID.class))).thenReturn(Map.of(
                "snapshotId", "s", "compositeScore", 50));
        when(webhookService.notifyDailyDigest(any())).thenReturn(Map.of("delivered", false));

        ContinuousDetectService svc = new ContinuousDetectService(
                dailyDigestService, detectPathOpsService, webhookService, auditService,
                asmHistoryService, leadershipDepthService);
        svc.armForTests();
        assertTrue(svc.isArmed());
        svc.tick();

        ArgumentCaptor<Map<String, Object>> cap = ArgumentCaptor.forClass(Map.class);
        verify(webhookService).notifyDailyDigest(cap.capture());
        assertEquals("t", cap.getValue().get("subject"));
    }
}
