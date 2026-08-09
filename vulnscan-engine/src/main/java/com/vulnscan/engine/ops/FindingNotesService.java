package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.finding.FindingCommentService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Wave 442 — Finding notes lite (pinned/private/note-type).
 * Distinct from comments timeline — not DefectDojo notes SaaS.
 */
@Service
public class FindingNotesService {

    public static final String CUE =
            "Finding notes lite — pinned/private note-type cues; not DefectDojo notes SaaS";

    private final ObjectProvider<FindingCommentService> commentProvider;
    private final AuditService auditService;
    private final ConcurrentHashMap<String, List<Map<String, Object>>> notes = new ConcurrentHashMap<>();
    private final AtomicInteger seq = new AtomicInteger();

    public FindingNotesService(ObjectProvider<FindingCommentService> commentProvider,
                               AuditService auditService) {
        this.commentProvider = commentProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> list(String findingId, UUID tenantId) {
        String key = findingId == null || findingId.isBlank() ? "seed" : findingId;
        List<Map<String, Object>> items = notes.computeIfAbsent(key, k -> seedNotes());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("findingId", key);
        out.put("count", items.size());
        out.put("notes", items);
        out.put("commentsJoin", commentProvider.getIfAvailable() != null);
        out.put("wave", 442);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> add(String findingId, Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String key = findingId == null || findingId.isBlank() ? "seed" : findingId;
        String text = body != null && body.get("text") != null
                ? String.valueOf(body.get("text")) : "lab note";
        String type = body != null && body.get("noteType") != null
                ? String.valueOf(body.get("noteType")).trim().toUpperCase(Locale.ROOT) : "GENERAL";
        boolean pinned = body != null && Boolean.parseBoolean(String.valueOf(body.getOrDefault("pinned", false)));
        boolean priv = body != null && Boolean.parseBoolean(String.valueOf(body.getOrDefault("privateNote", false)));

        Map<String, Object> note = new LinkedHashMap<>();
        note.put("id", "note-" + seq.incrementAndGet());
        note.put("text", text);
        note.put("noteType", type);
        note.put("pinned", pinned);
        note.put("privateNote", priv);
        note.put("author", actor);
        note.put("createdAt", Instant.now().toString());

        if (!dryRun) {
            notes.computeIfAbsent(key, k -> new ArrayList<>()).add(note);
            auditService.record("FINDING_NOTE_ADD", actor, "FindingNotes", key, type, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("findingId", key);
        out.put("note", note);
        out.put("wave", 442);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> export(Map<String, Object> body, UUID tenantId) {
        String findingId = body != null && body.get("findingId") != null
                ? String.valueOf(body.get("findingId")) : null;
        if (findingId != null) return list(findingId, tenantId);
        List<Map<String, Object>> all = new ArrayList<>();
        for (Map.Entry<String, List<Map<String, Object>>> e : notes.entrySet()) {
            for (Map<String, Object> n : e.getValue()) {
                Map<String, Object> row = new LinkedHashMap<>(n);
                row.put("findingId", e.getKey());
                all.add(row);
            }
        }
        if (all.isEmpty()) all.addAll(seedNotes());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", all.size());
        out.put("notes", all);
        out.put("wave", 442);
        out.put("cue", CUE);
        return out;
    }

    private List<Map<String, Object>> seedNotes() {
        List<Map<String, Object>> list = new ArrayList<>();
        Map<String, Object> a = new LinkedHashMap<>();
        a.put("id", "note-seed-1");
        a.put("text", "Accepted risk pending counsel review");
        a.put("noteType", "RISK");
        a.put("pinned", true);
        a.put("privateNote", false);
        a.put("author", "system");
        a.put("createdAt", Instant.now().toString());
        list.add(a);
        return list;
    }
}
