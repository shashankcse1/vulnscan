package com.vulnscan.engine.ticket;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.audit.AuditService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class TicketingServiceTest {

    @Mock FindingRepository findingRepository;
    @Mock AuditService auditService;
    @Mock JiraFieldMapService jiraFieldMapService;
    @Mock ServiceNowFieldCatalogService serviceNowFieldCatalogService;

    @Test
    void localTicketRecordsReferenceOnFinding() {
        UUID id = UUID.randomUUID();
        FindingEntity f = new FindingEntity();
        f.setId(id);
        f.setTitle("Leaked key");
        f.setSeverity(Severity.HIGH);
        f.setCategory(FindingCategory.SECRET);
        when(findingRepository.findById(id)).thenReturn(Optional.of(f));
        when(findingRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        TicketingService svc = new TicketingService(findingRepository, auditService,
                jiraFieldMapService, serviceNowFieldCatalogService);
        Map<String, Object> result = svc.createTicket(id, "local", null);
        assertEquals("local", result.get("mode"));
        assertTrue(String.valueOf(result.get("ticketKey")).startsWith("VS-"));
        ArgumentCaptor<FindingEntity> cap = ArgumentCaptor.forClass(FindingEntity.class);
        verify(findingRepository).save(cap.capture());
        assertTrue(cap.getValue().getRemediation().contains("Ticket"));
    }

    @Test
    void addCommentLocalRecords() {
        TicketingService svc = new TicketingService(findingRepository, auditService,
                jiraFieldMapService, serviceNowFieldCatalogService);
        Map<String, Object> result = svc.addComment("VS-ABCD1234", "hello from wave 24", "local");
        assertEquals("local", result.get("mode"));
        assertEquals(true, result.get("recorded"));
        verify(auditService).record(org.mockito.ArgumentMatchers.eq("TICKET_COMMENT_OUTBOUND"),
                any(), any(), any(), any());
    }
}
