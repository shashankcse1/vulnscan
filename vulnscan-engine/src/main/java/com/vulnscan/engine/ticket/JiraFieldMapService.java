package com.vulnscan.engine.ticket;

import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.JiraFieldMapEntity;
import com.vulnscan.core.entity.JiraFieldSyncStateEntity;
import com.vulnscan.core.entity.RemediationCampaignEntity;
import com.vulnscan.core.entity.TicketAttachmentStubEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.JiraFieldMapRepository;
import com.vulnscan.core.repository.JiraFieldSyncStateRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.core.repository.TicketAttachmentStubRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.context.annotation.Lazy;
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
 * Wave 66 — Jira custom-field map CRUD + outbound/inbound apply lite.
 * Maps vulnscan attrs → customfield_XXXXX (Jira REST field IDs).
 */
@Service
public class JiraFieldMapService {

    private static final List<String> SOURCE_PATHS = List.of(
            "finding.severity", "finding.cveId", "finding.packageName", "finding.assignee",
            "finding.status", "finding.fingerprint", "campaign.status", "campaign.assignee",
            "campaign.title");

    private final JiraFieldMapRepository mapRepository;
    private final JiraFieldSyncStateRepository syncStateRepository;
    private final TicketAttachmentStubRepository attachmentRepository;
    private final FindingRepository findingRepository;
    private final RemediationCampaignRepository campaignRepository;
    private final TicketingService ticketingService;
    private final AuditService auditService;

    public JiraFieldMapService(JiraFieldMapRepository mapRepository,
                               JiraFieldSyncStateRepository syncStateRepository,
                               TicketAttachmentStubRepository attachmentRepository,
                               FindingRepository findingRepository,
                               RemediationCampaignRepository campaignRepository,
                               @Lazy TicketingService ticketingService,
                               AuditService auditService) {
        this.mapRepository = mapRepository;
        this.syncStateRepository = syncStateRepository;
        this.attachmentRepository = attachmentRepository;
        this.findingRepository = findingRepository;
        this.campaignRepository = campaignRepository;
        this.ticketingService = ticketingService;
        this.auditService = auditService;
    }

    public Map<String, Object> list(UUID tenantId) {
        List<JiraFieldMapEntity> rows = tenantId == null
                ? mapRepository.findByTenantIdIsNullOrderByCreatedAtDesc()
                : mapRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        if (rows.isEmpty() && tenantId != null) {
            rows = mapRepository.findByTenantIdIsNullOrderByCreatedAtDesc();
        }
        // Also include all enabled for lab when empty
        if (rows.isEmpty()) {
            rows = mapRepository.findAll();
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", rows.size());
        out.put("items", rows.stream().map(this::toView).toList());
        out.put("sourcePaths", SOURCE_PATHS);
        out.put("transforms", List.of("IDENTITY", "SEVERITY_TO_JIRA", "STATUS_TO_JIRA", "UPPER"));
        out.put("cue", "Jira custom-field maps — sourcePath ↔ customfield_XXXXX");
        return out;
    }

    public Map<String, Object> get(UUID id) {
        return toView(require(id));
    }

    @Transactional
    public Map<String, Object> create(Map<String, Object> body, UUID tenantId, String actor) {
        if (body == null) throw new IllegalArgumentException("body required");
        String name = str(body, "name");
        String sourcePath = str(body, "sourcePath");
        String jiraFieldId = normalizeFieldId(str(body, "jiraFieldId"));
        if (name == null || name.isBlank()) throw new IllegalArgumentException("name is required");
        if (sourcePath == null || sourcePath.isBlank()) {
            throw new IllegalArgumentException("sourcePath is required (e.g. finding.severity)");
        }
        if (jiraFieldId == null) throw new IllegalArgumentException("jiraFieldId is required (customfield_XXXXX)");

        JiraFieldMapEntity e = new JiraFieldMapEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setName(name.trim());
        e.setProvider(str(body, "provider") == null ? "jira" : str(body, "provider"));
        e.setSourcePath(sourcePath.trim());
        e.setJiraFieldId(jiraFieldId);
        e.setValueTransform(str(body, "valueTransform") == null ? "IDENTITY" : str(body, "valueTransform"));
        e.setDirection(normalizeDirection(str(body, "direction")));
        e.setEnabled(body.get("enabled") == null || Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        e.setCreatedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        e.setCreatedBy(actor);
        mapRepository.save(e);
        auditService.record("JIRA_FIELD_MAP_CREATED", actor, "JiraFieldMap", e.getId().toString(),
                e.getSourcePath() + "→" + e.getJiraFieldId(), tenantId);
        Map<String, Object> out = toView(e);
        out.put("cue", "Field map created");
        return out;
    }

    @Transactional
    public Map<String, Object> update(UUID id, Map<String, Object> body, String actor, UUID tenantId) {
        JiraFieldMapEntity e = require(id);
        if (body != null) {
            if (body.get("name") != null) e.setName(String.valueOf(body.get("name")).trim());
            if (body.get("sourcePath") != null) e.setSourcePath(String.valueOf(body.get("sourcePath")).trim());
            if (body.get("jiraFieldId") != null) e.setJiraFieldId(normalizeFieldId(String.valueOf(body.get("jiraFieldId"))));
            if (body.get("valueTransform") != null) e.setValueTransform(String.valueOf(body.get("valueTransform")));
            if (body.get("direction") != null) e.setDirection(normalizeDirection(String.valueOf(body.get("direction"))));
            if (body.get("enabled") != null) e.setEnabled(Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        }
        e.setUpdatedAt(Instant.now());
        mapRepository.save(e);
        auditService.record("JIRA_FIELD_MAP_UPDATED", actor, "JiraFieldMap", id.toString(),
                e.getSourcePath(), tenantId);
        Map<String, Object> out = toView(e);
        out.put("cue", "Field map updated");
        return out;
    }

    @Transactional
    public Map<String, Object> delete(UUID id, String actor, UUID tenantId) {
        JiraFieldMapEntity e = require(id);
        mapRepository.delete(e);
        auditService.record("JIRA_FIELD_MAP_DELETED", actor, "JiraFieldMap", id.toString(),
                e.getName(), tenantId);
        return Map.of("deleted", true, "id", id.toString(), "cue", "Field map deleted");
    }

    /** Preview outbound field payload for a finding or free-form values. */
    public Map<String, Object> preview(Map<String, Object> body, UUID tenantId) {
        Map<String, Object> context = resolveContext(body);
        Map<String, Object> fields = buildOutboundFields(context, tenantId, "OUTBOUND");
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("fields", fields);
        out.put("mapCount", fields.size());
        out.put("context", context.keySet());
        out.put("cue", "Outbound custom-field preview (dry) — Jira fields object");
        return out;
    }

    /**
     * Push mapped/custom fields to a ticket (dry-run default).
     * Body: values{}, findingId?, dryRun, pushGithub→n/a.
     */
    @Transactional
    public Map<String, Object> syncFields(String ticketKey, Map<String, Object> body,
                                          UUID tenantId, String actor) {
        if (ticketKey == null || ticketKey.isBlank()) {
            throw new IllegalArgumentException("ticket key required");
        }
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        Map<String, Object> context = resolveContext(body);
        Map<String, Object> fields = buildOutboundFields(context, tenantId, "OUTBOUND");
        // Explicit jiraFieldId overrides (customfield_* or numeric); sourcePath keys stay in context only
        if (body != null && body.get("values") instanceof Map<?, ?> vals) {
            for (Map.Entry<?, ?> en : vals.entrySet()) {
                if (en.getKey() == null || en.getValue() == null) continue;
                String k = String.valueOf(en.getKey());
                if (k.startsWith("customfield_") || k.matches("\\d+")) {
                    fields.put(normalizeFieldId(k), en.getValue());
                }
            }
        }
        if (body != null && body.get("fields") instanceof Map<?, ?> explicit) {
            for (Map.Entry<?, ?> en : explicit.entrySet()) {
                if (en.getKey() != null && en.getValue() != null) {
                    fields.put(normalizeFieldId(String.valueOf(en.getKey())), en.getValue());
                }
            }
        }

        Map<String, Object> delivery = dryRun
                ? Map.of("delivered", false, "dryRun", true, "wouldUpdate", fields)
                : ticketingService.updateJiraFields(ticketKey, fields);

        if (!dryRun) {
            for (JiraFieldMapEntity map : enabledMaps(tenantId)) {
                if (!directionAllows(map, "OUTBOUND")) continue;
                Object val = fields.get(map.getJiraFieldId());
                recordSyncState(ticketKey, map.getId(), tenantId,
                        val == null ? null : String.valueOf(val), null,
                        Boolean.TRUE.equals(delivery.get("delivered")) ? "OK" : "FAILED",
                        delivery.get("error") == null ? null : String.valueOf(delivery.get("error")));
            }
            auditService.record("JIRA_FIELDS_SYNCED", actor, "Ticket", ticketKey,
                    "fields=" + fields.size() + " dryRun=" + dryRun, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ticketKey", ticketKey);
        out.put("dryRun", dryRun);
        out.put("fields", fields);
        out.put("delivery", delivery);
        out.put("cue", dryRun
                ? "Field sync dry-run — set dryRun:false to PUT Jira issue fields"
                : "Custom fields pushed to ticket");
        return out;
    }

    /** Apply inbound custom fields from webhook payload (called by TicketInboundSyncService). */
    @Transactional
    public Map<String, Object> applyInbound(String ticketKey, Map<String, Object> issueFields,
                                            UUID tenantId) {
        Map<String, Object> applied = new LinkedHashMap<>();
        if (ticketKey == null || issueFields == null || issueFields.isEmpty()) {
            return Map.of("applied", 0, "fields", applied);
        }
        List<JiraFieldMapEntity> maps = enabledMaps(tenantId);
        for (JiraFieldMapEntity map : maps) {
            if (!directionAllows(map, "INBOUND")) continue;
            Object raw = issueFields.get(map.getJiraFieldId());
            if (raw == null) continue;
            String value = extractInboundValue(raw);
            applyToLocal(ticketKey, map.getSourcePath(), value);
            recordSyncState(ticketKey, map.getId(), tenantId, null, value, "OK", null);
            applied.put(map.getSourcePath(), value);
        }
        if (!applied.isEmpty()) {
            auditService.record("TICKET_CUSTOM_FIELD_SYNC", "webhook", "Ticket", ticketKey,
                    "applied=" + applied.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("applied", applied.size());
        out.put("fields", applied);
        return out;
    }

    /** Build outbound Jira fields map for a finding (used by TicketingService.createJira). */
    public Map<String, Object> outboundFieldsForFinding(FindingEntity f, UUID tenantId) {
        Map<String, Object> ctx = new LinkedHashMap<>();
        if (f != null) {
            ctx.put("finding.severity", f.getSeverity() == null ? null : f.getSeverity().name());
            ctx.put("finding.cveId", f.getCveId());
            ctx.put("finding.packageName", f.getPackageName());
            ctx.put("finding.assignee", f.getAssignee());
            ctx.put("finding.status", f.getStatus() == null ? null : f.getStatus().name());
            ctx.put("finding.fingerprint", f.getFingerprint());
        }
        return buildOutboundFields(ctx, tenantId, "OUTBOUND");
    }

    @Transactional
    public Map<String, Object> addAttachmentStub(String ticketKey, Map<String, Object> body,
                                                 UUID tenantId, String actor) {
        if (ticketKey == null || ticketKey.isBlank()) {
            throw new IllegalArgumentException("ticket key required");
        }
        String filename = body == null ? null : str(body, "filename");
        if (filename == null || filename.isBlank()) {
            throw new IllegalArgumentException("filename is required");
        }
        TicketAttachmentStubEntity e = new TicketAttachmentStubEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setTicketKey(ticketKey);
        e.setProvider(str(body, "provider") == null ? "jira" : str(body, "provider"));
        e.setFilename(filename);
        e.setContentType(str(body, "contentType") == null ? "application/octet-stream" : str(body, "contentType"));
        if (body != null && body.get("sizeBytes") instanceof Number n) e.setSizeBytes(n.longValue());
        e.setStorageRef(str(body, "storageRef") == null
                ? "stub://" + e.getId() : str(body, "storageRef"));
        e.setMode("local");
        e.setJiraAttachmentId(str(body, "jiraAttachmentId"));
        String cue = str(body, "downloadCue");
        if (cue == null || cue.isBlank()) {
            cue = "cue://ticket/" + ticketKey + "/attachments/" + e.getId()
                    + "?filename=" + filename.replace(" ", "%20");
        }
        e.setDownloadCue(cue);
        boolean mimeOk = e.getContentType() != null && e.getContentType().contains("/");
        e.setMimeValidated(mimeOk);
        e.setChecksumSha256(str(body, "checksumSha256"));
        e.setCreatedAt(Instant.now());
        e.setCreatedBy(actor);
        attachmentRepository.save(e);
        auditService.record("TICKET_ATTACHMENT_STUB", actor, "Ticket", ticketKey, filename, tenantId);
        Map<String, Object> out = attachmentView(e);
        out.put("cue", "Attachment stub recorded with download cue (not full Jira binary upload)");
        return out;
    }

    public Map<String, Object> listAttachments(String ticketKey) {
        List<Map<String, Object>> items = attachmentRepository.findByTicketKeyOrderByCreatedAtDesc(ticketKey)
                .stream().map(this::attachmentView).toList();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ticketKey", ticketKey);
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Ticket attachment stubs (Wave 79 download cues)");
        return out;
    }

    public Map<String, Object> getAttachment(String ticketKey, UUID id) {
        TicketAttachmentStubEntity e = attachmentRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Attachment stub not found"));
        if (ticketKey != null && !ticketKey.equalsIgnoreCase(e.getTicketKey())) {
            throw new IllegalArgumentException("Attachment does not belong to ticket " + ticketKey);
        }
        Map<String, Object> out = attachmentView(e);
        out.put("downloadAvailable", false);
        out.put("downloadHint", "Metadata-only stub — binary bytes not stored (Wave 79 lite)");
        out.put("cue", "Attachment metadata + download cue");
        return out;
    }

    public Map<String, Object> syncState(String ticketKey) {
        List<Map<String, Object>> items = new ArrayList<>();
        for (JiraFieldSyncStateEntity s : syncStateRepository.findByTicketKeyOrderByLastSyncedAtDesc(ticketKey)) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("fieldMapId", s.getFieldMapId().toString());
            m.put("lastOutboundValue", s.getLastOutboundValue());
            m.put("lastInboundValue", s.getLastInboundValue());
            m.put("lastSyncedAt", s.getLastSyncedAt() == null ? null : s.getLastSyncedAt().toString());
            m.put("lastStatus", s.getLastStatus());
            m.put("lastError", s.getLastError());
            items.add(m);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ticketKey", ticketKey);
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Per-ticket field sync state");
        return out;
    }

    private Map<String, Object> buildOutboundFields(Map<String, Object> context, UUID tenantId, String dir) {
        Map<String, Object> fields = new LinkedHashMap<>();
        for (JiraFieldMapEntity map : enabledMaps(tenantId)) {
            // Wave 87 — Jira outbound ignores ServiceNow maps (provider=servicenow|snow)
            String provider = map.getProvider() == null ? "jira" : map.getProvider().toLowerCase(Locale.ROOT);
            if ("servicenow".equals(provider) || "snow".equals(provider)) continue;
            if (!directionAllows(map, dir)) continue;
            Object raw = context.get(map.getSourcePath());
            if (raw == null && context.get("values") instanceof Map<?, ?> vals) {
                raw = vals.get(map.getSourcePath());
            }
            if (raw == null) continue;
            fields.put(map.getJiraFieldId(), transform(String.valueOf(raw), map.getValueTransform()));
        }
        return fields;
    }

    private Map<String, Object> resolveContext(Map<String, Object> body) {
        Map<String, Object> ctx = new LinkedHashMap<>();
        if (body != null && body.get("values") instanceof Map<?, ?> vals) {
            for (Map.Entry<?, ?> en : vals.entrySet()) {
                if (en.getKey() != null) ctx.put(String.valueOf(en.getKey()), en.getValue());
            }
        }
        if (body != null && body.get("findingId") != null) {
            try {
                UUID fid = UUID.fromString(String.valueOf(body.get("findingId")));
                findingRepository.findById(fid).ifPresent(f -> {
                    ctx.put("finding.severity", f.getSeverity() == null ? null : f.getSeverity().name());
                    ctx.put("finding.cveId", f.getCveId());
                    ctx.put("finding.packageName", f.getPackageName());
                    ctx.put("finding.assignee", f.getAssignee());
                    ctx.put("finding.status", f.getStatus() == null ? null : f.getStatus().name());
                    ctx.put("finding.fingerprint", f.getFingerprint());
                });
            } catch (Exception ignored) {
            }
        }
        if (body != null && body.get("campaignId") != null) {
            try {
                UUID cid = UUID.fromString(String.valueOf(body.get("campaignId")));
                campaignRepository.findById(cid).ifPresent(c -> {
                    ctx.put("campaign.status", c.getStatus());
                    ctx.put("campaign.assignee", c.getAssignee());
                    ctx.put("campaign.title", c.getTitle());
                });
            } catch (Exception ignored) {
            }
        }
        return ctx;
    }

    private void applyToLocal(String ticketKey, String sourcePath, String value) {
        if (value == null) return;
        String needle = "Ticket " + ticketKey;
        if (sourcePath != null && sourcePath.startsWith("campaign.")) {
            for (RemediationCampaignEntity c : campaignRepository.findAll()) {
                if (c.getTicketKey() == null || !c.getTicketKey().equalsIgnoreCase(ticketKey)) continue;
                if ("campaign.assignee".equals(sourcePath)) c.setAssignee(value);
                if ("campaign.status".equals(sourcePath)) c.setStatus(value);
                c.setUpdatedAt(Instant.now());
                campaignRepository.save(c);
            }
        }
        if (sourcePath != null && sourcePath.startsWith("finding.")) {
            for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
                String rem = f.getRemediation() == null ? "" : f.getRemediation();
                if (!rem.contains(needle) && !rem.contains(ticketKey)) continue;
                if ("finding.assignee".equals(sourcePath)) f.setAssignee(value);
                findingRepository.save(f);
            }
        }
    }

    private void recordSyncState(String ticketKey, UUID mapId, UUID tenantId,
                                 String outbound, String inbound, String status, String error) {
        JiraFieldSyncStateEntity s = syncStateRepository.findByTicketKeyAndFieldMapId(ticketKey, mapId)
                .orElseGet(JiraFieldSyncStateEntity::new);
        if (s.getId() == null) {
            s.setId(UUID.randomUUID());
            s.setTicketKey(ticketKey);
            s.setFieldMapId(mapId);
            s.setTenantId(tenantId);
        }
        if (outbound != null) s.setLastOutboundValue(truncate(outbound, 1024));
        if (inbound != null) s.setLastInboundValue(truncate(inbound, 1024));
        s.setLastSyncedAt(Instant.now());
        s.setLastStatus(status);
        s.setLastError(error == null ? null : truncate(error, 512));
        syncStateRepository.save(s);
    }

    private List<JiraFieldMapEntity> enabledMaps(UUID tenantId) {
        List<JiraFieldMapEntity> all = mapRepository.findByEnabledTrueOrderByCreatedAtDesc();
        if (tenantId == null) return all;
        List<JiraFieldMapEntity> scoped = new ArrayList<>();
        for (JiraFieldMapEntity m : all) {
            if (m.getTenantId() == null || tenantId.equals(m.getTenantId())) scoped.add(m);
        }
        return scoped;
    }

    private JiraFieldMapEntity require(UUID id) {
        return mapRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Field map not found"));
    }

    private Map<String, Object> toView(JiraFieldMapEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("name", e.getName());
        m.put("provider", e.getProvider());
        m.put("sourcePath", e.getSourcePath());
        m.put("jiraFieldId", e.getJiraFieldId());
        m.put("catalogFieldId", e.getCatalogFieldId() == null ? null : e.getCatalogFieldId().toString());
        m.put("valueTransform", e.getValueTransform());
        m.put("direction", e.getDirection());
        m.put("enabled", e.isEnabled());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        m.put("createdBy", e.getCreatedBy());
        return m;
    }

    private Map<String, Object> attachmentView(TicketAttachmentStubEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("ticketKey", e.getTicketKey());
        m.put("filename", e.getFilename());
        m.put("contentType", e.getContentType());
        m.put("sizeBytes", e.getSizeBytes());
        m.put("storageRef", e.getStorageRef());
        m.put("mode", e.getMode());
        m.put("jiraAttachmentId", e.getJiraAttachmentId());
        m.put("downloadCue", e.getDownloadCue());
        m.put("mimeValidated", Boolean.TRUE.equals(e.getMimeValidated()));
        m.put("checksumSha256", e.getChecksumSha256());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("createdBy", e.getCreatedBy());
        return m;
    }

    private static Object transform(String raw, String transform) {
        if (raw == null) return null;
        String t = transform == null ? "IDENTITY" : transform.toUpperCase(Locale.ROOT);
        return switch (t) {
            case "SEVERITY_TO_JIRA" -> switch (raw.toUpperCase(Locale.ROOT)) {
                case "CRITICAL" -> "Highest";
                case "HIGH" -> "High";
                case "MEDIUM" -> "Medium";
                case "LOW" -> "Low";
                default -> raw;
            };
            case "STATUS_TO_JIRA" -> switch (raw.toUpperCase(Locale.ROOT)) {
                case "OPEN" -> "To Do";
                case "IN_PROGRESS" -> "In Progress";
                case "FIXED", "CLOSED" -> "Done";
                default -> raw;
            };
            case "UPPER" -> raw.toUpperCase(Locale.ROOT);
            default -> raw;
        };
    }

    private static String extractInboundValue(Object raw) {
        if (raw instanceof Map<?, ?> m) {
            if (m.get("value") != null) return String.valueOf(m.get("value"));
            if (m.get("name") != null) return String.valueOf(m.get("name"));
            if (m.get("displayName") != null) return String.valueOf(m.get("displayName"));
        }
        return String.valueOf(raw);
    }

    private static boolean directionAllows(JiraFieldMapEntity map, String dir) {
        String d = map.getDirection() == null ? "BOTH" : map.getDirection().toUpperCase(Locale.ROOT);
        return "BOTH".equals(d) || dir.equalsIgnoreCase(d);
    }

    private static String normalizeDirection(String raw) {
        if (raw == null || raw.isBlank()) return "BOTH";
        String d = raw.trim().toUpperCase(Locale.ROOT);
        if (List.of("OUTBOUND", "INBOUND", "BOTH").contains(d)) return d;
        return "BOTH";
    }

    private static String normalizeFieldId(String raw) {
        if (raw == null || raw.isBlank()) return null;
        String s = raw.trim();
        if (s.matches("\\d+")) return "customfield_" + s;
        return s;
    }

    private static String str(Map<String, Object> m, String key) {
        if (m == null || m.get(key) == null) return null;
        String s = String.valueOf(m.get(key)).trim();
        return s.isBlank() || "null".equalsIgnoreCase(s) ? null : s;
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max);
    }
}
