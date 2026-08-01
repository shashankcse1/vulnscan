package com.vulnscan.engine.iast;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.repository.IastEventRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.audit.AuditService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class IastIngestServiceTest {

    @Mock IastEventRepository eventRepository;
    @Mock AuditService auditService;
    @Mock IastAgentRegistryService agentRegistryService;

    @TempDir
    Path dir;

    private IastIngestService service() {
        return new IastIngestService(eventRepository, auditService, agentRegistryService);
    }

    @Test
    void ingestPersistsEvents() {
        when(eventRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        IastIngestService svc = service();
        Map<String, Object> r = svc.ingest(List.of(Map.of(
                "agentId", "a1",
                "appName", "app",
                "eventType", "SQL_INJECTION",
                "severity", "CRITICAL",
                "title", "sqli",
                "location", "Dao.java:10",
                "evidence", "OR 1=1"
        )));
        assertEquals(1, r.get("ingested"));
        verify(eventRepository).save(any());
        verify(auditService).record(any(), any(), any(), any(), any());
    }

    @Test
    void ingestPersistsLanguageNormalized() {
        when(eventRepository.save(any())).thenAnswer(inv -> {
            var ent = inv.getArgument(0, com.vulnscan.core.entity.IastEventEntity.class);
            assertEquals("node", ent.getLanguage());
            return ent;
        });
        IastIngestService svc = service();
        Map<String, Object> r = svc.ingest(List.of(Map.of(
                "agentId", "n1",
                "appName", "api",
                "language", "javascript",
                "eventType", "SQL_INJECTION",
                "severity", "HIGH",
                "title", "sqli",
                "location", "a.js:1",
                "evidence", "bad"
        )));
        assertEquals(1, r.get("ingested"));
    }

    @Test
    void normalizeLanguageAliases() {
        assertEquals("node", IastIngestService.normalizeLanguage("js"));
        assertEquals("dotnet", IastIngestService.normalizeLanguage("csharp"));
        assertEquals("python", IastIngestService.normalizeLanguage("py"));
        assertEquals("go", IastIngestService.normalizeLanguage("golang"));
        assertEquals(null, IastIngestService.normalizeLanguage(""));
    }

    @Test
    void scanEventsFileProducesFindings() throws Exception {
        Path f = dir.resolve("events.json");
        Files.writeString(f, """
                {"events":[{"agentId":"a","appName":"x","language":"node","eventType":"SQL_INJECTION","severity":"CRITICAL",
                "title":"sqli","location":"Dao","evidence":"bad"}]}
                """);
        when(eventRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        IastIngestService svc = service();
        List<FindingDraft> findings = svc.scanEventsFile(f);
        assertTrue(findings.stream().anyMatch(d -> d.getCategory() == FindingCategory.SAST
                && d.getSubCategory() != null && d.getSubCategory().contains("IAST")
                && d.getSubCategory().contains("node")));
    }
}
