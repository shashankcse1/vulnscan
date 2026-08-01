package com.vulnscan.engine.watch;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.WatchlistEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.WatchlistRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 41 — CVE / package watchlists with finding match rollup.
 */
@Service
public class WatchlistService {

    private final WatchlistRepository repository;
    private final FindingRepository findingRepository;
    private final AuditService auditService;

    public WatchlistService(WatchlistRepository repository,
                            FindingRepository findingRepository,
                            AuditService auditService) {
        this.repository = repository;
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId) {
        List<WatchlistEntity> items = repository.findAll().stream()
                .filter(w -> tenantId == null || tenantId.equals(w.getTenantId()) || w.getTenantId() == null)
                .toList();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items.stream().map(this::toView).toList());
        out.put("cue", "CVE/package watchlists — POST to add; GET /watchlists/matches for hits");
        return out;
    }

    @Transactional
    public Map<String, Object> create(Map<String, Object> body, UUID tenantId, String actor) {
        if (body == null || body.get("value") == null || String.valueOf(body.get("value")).isBlank()) {
            throw new IllegalArgumentException("value is required");
        }
        String kind = body.get("kind") == null ? "CVE" : String.valueOf(body.get("kind")).trim().toUpperCase(Locale.ROOT);
        if (!kind.equals("CVE") && !kind.equals("PACKAGE") && !kind.equals("REPO")) {
            throw new IllegalArgumentException("kind must be CVE, PACKAGE, or REPO");
        }
        WatchlistEntity e = new WatchlistEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setKind(kind);
        e.setValue(String.valueOf(body.get("value")).trim());
        if (body.get("note") != null) e.setNote(String.valueOf(body.get("note")));
        if (body.get("enabled") != null) e.setEnabled(Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        e.setCreatedAt(Instant.now());
        e.setCreatedBy(actor);
        repository.save(e);
        auditService.record("WATCHLIST_CREATED", actor, "Watchlist", e.getId().toString(),
                kind + ":" + e.getValue(), tenantId);
        Map<String, Object> out = toView(e);
        out.put("cue", "Watchlist entry created");
        return out;
    }

    @Transactional
    public Map<String, Object> delete(UUID id, String actor) {
        boolean ok = repository.findById(id).map(e -> {
            repository.delete(e);
            return true;
        }).orElse(false);
        if (ok) {
            auditService.record("WATCHLIST_DELETED", actor, "Watchlist", id.toString(), "deleted", null);
        }
        return Map.of("deleted", ok, "id", id.toString());
    }

    @Transactional(readOnly = true)
    public Map<String, Object> matches(UUID tenantId, int limit) {
        int cap = Math.max(1, Math.min(limit, 200));
        List<WatchlistEntity> watches = repository.findByEnabledTrue().stream()
                .filter(w -> tenantId == null || tenantId.equals(w.getTenantId()) || w.getTenantId() == null)
                .toList();
        List<Map<String, Object>> hits = new ArrayList<>();
        for (WatchlistEntity w : watches) {
            String needle = w.getValue() == null ? "" : w.getValue().toLowerCase(Locale.ROOT);
            if (needle.isBlank()) continue;
            for (FindingEntity f : findingRepository.findAll()) {
                if (hits.size() >= cap) break;
                if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
                boolean match = switch (w.getKind()) {
                    case "CVE" -> f.getCveId() != null && f.getCveId().toLowerCase(Locale.ROOT).contains(needle);
                    case "PACKAGE" -> f.getPackageName() != null
                            && f.getPackageName().toLowerCase(Locale.ROOT).contains(needle);
                    case "REPO" -> {
                        try {
                            var job = f.getScanJob();
                            yield job != null && job.getTarget() != null
                                    && job.getTarget().toLowerCase(Locale.ROOT).contains(needle);
                        } catch (Exception e) {
                            yield false;
                        }
                    }
                    default -> false;
                };
                if (!match) continue;
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("watchlistId", w.getId().toString());
                row.put("kind", w.getKind());
                row.put("value", w.getValue());
                row.put("findingId", f.getId().toString());
                row.put("title", f.getTitle());
                row.put("severity", f.getSeverity() == null ? null : f.getSeverity().name());
                row.put("cveId", f.getCveId());
                row.put("packageName", f.getPackageName());
                hits.add(row);
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("watchCount", watches.size());
        out.put("matchCount", hits.size());
        out.put("matches", hits);
        out.put("cue", "Open findings matching enabled watchlists");
        return out;
    }

    private Map<String, Object> toView(WatchlistEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("kind", e.getKind());
        m.put("value", e.getValue());
        m.put("note", e.getNote());
        m.put("enabled", e.isEnabled());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("createdBy", e.getCreatedBy());
        return m;
    }
}
