package com.vulnscan.engine.iast;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.IastEventEntity;
import com.vulnscan.core.repository.IastEventRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class IastIngestService {

    private final IastEventRepository eventRepository;
    private final AuditService auditService;
    private final IastAgentRegistryService agentRegistryService;
    private final ObjectMapper mapper = new ObjectMapper();

    public IastIngestService(IastEventRepository eventRepository,
                             AuditService auditService,
                             IastAgentRegistryService agentRegistryService) {
        this.eventRepository = eventRepository;
        this.auditService = auditService;
        this.agentRegistryService = agentRegistryService;
    }

    @Transactional
    public Map<String, Object> ingest(List<Map<String, Object>> events) {
        int n = 0;
        Map<String, int[]> agentTouch = new LinkedHashMap<>();
        for (Map<String, Object> e : events) {
            IastEventEntity ent = new IastEventEntity();
            ent.setId(UUID.randomUUID());
            String agentId = str(e.get("agentId"));
            String appName = str(e.get("appName"));
            String language = normalizeLanguage(e.get("language"));
            ent.setAgentId(agentId);
            ent.setAppName(appName);
            ent.setLanguage(language);
            ent.setEventType(str(e.getOrDefault("eventType", "RUNTIME")));
            ent.setSeverity(str(e.getOrDefault("severity", "HIGH")));
            ent.setTitle(str(e.getOrDefault("title", "IAST event")));
            ent.setLocation(str(e.get("location")));
            ent.setEvidence(str(e.get("evidence")));
            ent.setCreatedAt(Instant.now());
            eventRepository.save(ent);
            n++;
            if (agentId != null && !agentId.isBlank()) {
                String version = str(e.get("agentVersion"));
                if (version == null) version = str(e.get("version"));
                String key = agentId + "\0" + (language == null ? "" : language) + "\0"
                        + (appName == null ? "" : appName) + "\0" + (version == null ? "" : version);
                agentTouch.computeIfAbsent(key, k -> new int[]{0})[0]++;
            }
        }
        for (Map.Entry<String, int[]> entry : agentTouch.entrySet()) {
            String[] parts = entry.getKey().split("\0", -1);
            agentRegistryService.touch(parts[0],
                    parts.length > 1 && !parts[1].isBlank() ? parts[1] : null,
                    parts.length > 2 && !parts[2].isBlank() ? parts[2] : null,
                    parts.length > 3 && !parts[3].isBlank() ? parts[3] : null,
                    entry.getValue()[0]);
        }
        auditService.record("IAST_INGEST", "agent", "IastEvent", "batch", "count=" + n);
        return Map.of("ingested", n);
    }

    public List<FindingDraft> scanEventsFile(Path path) {
        List<FindingDraft> findings = new ArrayList<>();
        try {
            if (!Files.isRegularFile(path)) {
                return List.of(info("IAST events file not found", path.toString()));
            }
            JsonNode root = mapper.readTree(Files.readString(path));
            JsonNode arr = root.isArray() ? root : root.path("events");
            if (!arr.isArray()) return findings;
            List<Map<String, Object>> batch = new ArrayList<>();
            for (JsonNode n : arr) {
                Map<String, Object> m = new LinkedHashMap<>();
                n.fields().forEachRemaining(e -> m.put(e.getKey(), e.getValue().isValueNode()
                        ? e.getValue().asText() : e.getValue().toString()));
                batch.add(m);
                findings.add(toFinding(n));
            }
            ingest(batch);
        } catch (Exception e) {
            findings.add(info("IAST parse failed", e.getMessage()));
        }
        return findings;
    }

    public List<IastEventEntity> recent() {
        return eventRepository.findTop100ByOrderByCreatedAtDesc();
    }

    private FindingDraft toFinding(JsonNode n) {
        String sev = n.path("severity").asText("HIGH");
        String lang = normalizeLanguage(n.path("language").asText(null));
        String sub = "IAST|" + n.path("eventType").asText("RUNTIME");
        if (lang != null) {
            sub = sub + "|" + lang;
        }
        return new FindingDraft()
                .setTitle(n.path("title").asText("IAST runtime finding"))
                .setDescription(n.path("evidence").asText(n.path("description").asText("")))
                .setSeverity(mapSev(sev))
                .setCategory(FindingCategory.SAST)
                .setSubCategory(sub)
                .setLocation(n.path("location").asText(""))
                .setRemediation("Fix the runtime-tainted sink; verify with IAST agent re-run.")
                .setEngineUsed(lang == null ? "iast-agent@0.1" : "iast-" + lang + "@0.1")
                .setRawTool("iast")
                .setFingerprint("iast|" + (lang == null ? "" : lang + "|") + n.path("eventType").asText()
                        + "|" + n.path("location").asText() + "|" + n.path("title").asText());
    }

    /** Wave 22 — optional language tag for shared HTTP contract (java/node/python/dotnet/go). */
    static String normalizeLanguage(Object raw) {
        if (raw == null) return null;
        String s = String.valueOf(raw).trim().toLowerCase();
        if (s.isEmpty() || "null".equals(s)) return null;
        return switch (s) {
            case "js", "javascript", "nodejs", "typescript", "ts" -> "node";
            case "py" -> "python";
            case "csharp", "c#", "net", ".net" -> "dotnet";
            case "golang" -> "go";
            default -> s.length() > 32 ? s.substring(0, 32) : s;
        };
    }

    private Severity mapSev(String s) {
        return switch (s.toUpperCase()) {
            case "CRITICAL" -> Severity.CRITICAL;
            case "HIGH" -> Severity.HIGH;
            case "LOW" -> Severity.LOW;
            case "INFO" -> Severity.INFO;
            default -> Severity.MEDIUM;
        };
    }

    private FindingDraft info(String title, String desc) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription(desc)
                .setSeverity(Severity.INFO)
                .setCategory(FindingCategory.INFO)
                .setEngineUsed("iast-agent@0.1")
                .setFingerprint("iast|info|" + title);
    }

    private String str(Object o) {
        return o == null ? null : String.valueOf(o);
    }
}
