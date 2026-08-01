package com.vulnscan.engine.fix;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.audit.AuditService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class FixPrServiceTest {

    @Mock FindingRepository findingRepository;
    @Mock AuditService auditService;
    @Mock ManifestPatcher manifestPatcher;
    @Mock AiCodePatcher aiCodePatcher;
    @Mock com.vulnscan.engine.cnapp.DetectRemediationService detectRemediationService;
    @Mock FixPrLifecycleService fixPrLifecycleService;
    @InjectMocks FixPrService service;

    @Test
    void dryRunDefaultPlansWithoutGithubToken() {
        UUID scanId = UUID.randomUUID();
        FindingEntity reachable = finding(FindingCategory.SCA, Severity.MEDIUM, "log4j", "REACHABLE");
        FindingEntity other = finding(FindingCategory.SAST, Severity.HIGH, null, null);
        when(findingRepository.findByScanJobId(scanId)).thenReturn(List.of(other, reachable));

        Map<String, Object> out = service.createFixPr(scanId, "acme/demo", "main", Map.of());
        assertTrue(Boolean.TRUE.equals(out.get("dryRun")));
        assertNull(out.get("pullRequestUrl"));
        assertEquals(2, out.get("findingsIncluded"));
        assertEquals(1L, out.get("reachableCount"));
        verify(auditService).record(eq("FIX_PR_DRY_RUN"), eq("api"), eq("ScanJob"),
                eq(scanId.toString()), contains("reachable=1"));
    }

    @Test
    void liveRequiresConfirmAndReason() {
        assertThrows(IllegalArgumentException.class, () ->
                FixPrService.requireLiveConfirm(Map.of("confirmAction", false, "reason", "ok-reason")));
        assertThrows(IllegalArgumentException.class, () ->
                FixPrService.requireLiveConfirm(Map.of("confirmAction", true, "reason", "x")));
        FixPrService.requireLiveConfirm(Map.of("confirmAction", true, "reason", "poc-ok"));
    }

    @Test
    void selectFindingsPrefersReachable() {
        FindingEntity reachable = finding(FindingCategory.SCA, Severity.LOW, "log4j", "REACHABLE");
        FindingEntity high = finding(FindingCategory.SAST, Severity.HIGH, null, null);
        List<FindingEntity> selected = FixPrService.selectFindings(List.of(high, reachable));
        assertEquals("REACHABLE", selected.get(0).getComplianceTags());
        assertTrue(FixPrService.isReachable(reachable));
        assertFalse(FixPrService.isReachable(high));
    }

    @Test
    void flagDefaults() {
        assertTrue(FixPrService.flag(Map.of(), "dryRun", true));
        assertFalse(FixPrService.flag(Map.of("aiPatches", false), "aiPatches", true));
        assertTrue(FixPrService.flag(Map.of("dryRun", "true"), "dryRun", false));
    }

    private static FindingEntity finding(FindingCategory cat, Severity sev, String pkg, String tags) {
        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setCategory(cat);
        f.setSeverity(sev);
        f.setPackageName(pkg);
        f.setComplianceTags(tags);
        f.setTitle(pkg == null ? cat.name() : pkg + " issue");
        return f;
    }
}
