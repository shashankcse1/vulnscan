package com.vulnscan.engine.iast;

import com.vulnscan.core.entity.IastAgentEntity;
import com.vulnscan.core.repository.IastAgentRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Wave 35 — track polyglot IAST agents from ingest heartbeats. */
@Service
public class IastAgentRegistryService {

    private final IastAgentRepository repository;

    public IastAgentRegistryService(IastAgentRepository repository) {
        this.repository = repository;
    }

    @Transactional
    public void touch(String agentId, String language, String appName, String version, int eventDelta) {
        if (agentId == null || agentId.isBlank()) return;
        String trimmed = agentId.trim();
        final String key = trimmed.length() > 128 ? trimmed.substring(0, 128) : trimmed;
        String langRaw = language == null || language.isBlank() ? "unknown" : language.trim().toLowerCase();
        final String lang = langRaw.length() > 32 ? langRaw.substring(0, 32) : langRaw;
        IastAgentEntity e = repository.findByAgentKey(key).orElseGet(() -> {
            IastAgentEntity n = new IastAgentEntity();
            n.setId(UUID.randomUUID());
            n.setAgentKey(key);
            n.setCreatedAt(Instant.now());
            n.setEventCount(0);
            return n;
        });
        e.setLanguage(lang);
        if (appName != null && !appName.isBlank()) e.setAppName(appName.trim());
        if (version != null && !version.isBlank()) e.setVersion(version.trim());
        e.setLastSeenAt(Instant.now());
        e.setEventCount(e.getEventCount() + Math.max(0, eventDelta));
        repository.save(e);
    }

    public List<Map<String, Object>> list(String language) {
        List<IastAgentEntity> rows = language == null || language.isBlank()
                ? repository.findTop100ByOrderByLastSeenAtDesc()
                : repository.findByLanguageOrderByLastSeenAtDesc(language.trim().toLowerCase());
        return rows.stream().map(this::view).toList();
    }

    public Map<String, Object> summary() {
        List<IastAgentEntity> all = repository.findTop100ByOrderByLastSeenAtDesc();
        Map<String, Long> byLang = new LinkedHashMap<>();
        for (IastAgentEntity a : all) {
            byLang.merge(a.getLanguage() == null ? "unknown" : a.getLanguage(), 1L, Long::sum);
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("agentCount", all.size());
        m.put("byLanguage", byLang);
        m.put("cue", "Polyglot IAST agent registry — Java + Node + Python + .NET agents");
        return m;
    }

    private Map<String, Object> view(IastAgentEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("agentId", e.getAgentKey());
        m.put("language", e.getLanguage());
        m.put("appName", e.getAppName());
        m.put("version", e.getVersion());
        m.put("lastSeenAt", e.getLastSeenAt() == null ? null : e.getLastSeenAt().toString());
        m.put("eventCount", e.getEventCount());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        return m;
    }
}
