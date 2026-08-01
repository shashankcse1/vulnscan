package com.vulnscan.engine.service;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.engine.audit.AuditService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ReimportMergeServiceTest {

    @Mock FindingRepository findingRepository;
    @Mock ScanJobRepository scanJobRepository;
    @Mock AuditService auditService;

    @Test
    void mergesPreserveTriageAndFixesAbsent() {
        UUID current = UUID.randomUUID();
        UUID against = UUID.randomUUID();
        when(scanJobRepository.findById(current)).thenReturn(Optional.of(new ScanJobEntity()));
        when(scanJobRepository.findById(against)).thenReturn(Optional.of(new ScanJobEntity()));

        FindingEntity prevKeep = finding("shared-fp", FindingStatus.ACCEPTED, "alice",
                Instant.parse("2020-01-01T00:00:00Z"));
        FindingEntity prevGone = finding("gone-fp", FindingStatus.OPEN, null, Instant.parse("2020-01-01T00:00:00Z"));
        FindingEntity currShared = finding("shared-fp", FindingStatus.OPEN, null, Instant.now());
        FindingEntity currNew = finding("new-fp", FindingStatus.OPEN, null, Instant.now());

        when(findingRepository.findByScanJobId(current)).thenReturn(List.of(currShared, currNew));
        when(findingRepository.findByScanJobId(against)).thenReturn(List.of(prevKeep, prevGone));
        when(findingRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        ReimportMergeService svc = new ReimportMergeService(findingRepository, scanJobRepository, auditService);
        Map<String, Object> out = svc.merge(current, against, "tester");

        assertEquals(1, out.get("new"));
        assertEquals(1, out.get("existing"));
        assertEquals(1, out.get("fixed"));
        assertEquals(1, out.get("preservedTriage"));
        assertEquals(FindingStatus.ACCEPTED, currShared.getStatus());
        assertEquals("alice", currShared.getAssignee());
        assertEquals(Instant.parse("2020-01-01T00:00:00Z"), currShared.getFirstSeen());
        assertEquals(FindingStatus.FIXED, prevGone.getStatus());
        verify(auditService).record(any(), any(), any(), any(), any());
        verify(findingRepository, atLeastOnce()).save(any());
    }

    private static FindingEntity finding(String fp, FindingStatus status, String assignee, Instant firstSeen) {
        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setFingerprint(fp);
        f.setStatus(status);
        f.setAssignee(assignee);
        f.setFirstSeen(firstSeen);
        f.setLastSeen(firstSeen);
        f.setSeverity(Severity.HIGH);
        f.setTitle(fp);
        return f;
    }
}
