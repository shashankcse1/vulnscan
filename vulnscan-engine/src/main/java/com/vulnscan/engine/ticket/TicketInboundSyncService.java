package com.vulnscan.engine.ticket;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RemediationCampaignEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.config.VulnScanProperties;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Wave 17 — inbound ticket status sync.
 * Wave 24 — comment + assignee sync lite.
 * Wave 66 — custom-field apply via JiraFieldMapService.
 */
@Service
public class TicketInboundSyncService {

    private final RemediationCampaignRepository campaignRepository;
    private final FindingRepository findingRepository;
    private final AuditService auditService;
    private final VulnScanProperties properties;
    private final JiraFieldMapService jiraFieldMapService;

    public TicketInboundSyncService(RemediationCampaignRepository campaignRepository,
                                    FindingRepository findingRepository,
                                    AuditService auditService,
                                    VulnScanProperties properties,
                                    JiraFieldMapService jiraFieldMapService) {
        this.campaignRepository = campaignRepository;
        this.findingRepository = findingRepository;
        this.auditService = auditService;
        this.properties = properties;
        this.jiraFieldMapService = jiraFieldMapService;
    }

    public boolean secretConfigured() {
        String s = properties.getTicket().getWebhookSecret();
        return s != null && !s.isBlank();
    }

    public boolean secretMatches(String provided) {
        if (!secretConfigured()) return true;
        String expected = properties.getTicket().getWebhookSecret();
        if (provided == null || expected.length() != provided.length()) return false;
        int r = 0;
        for (int i = 0; i < expected.length(); i++) {
            r |= expected.charAt(i) ^ provided.charAt(i);
        }
        return r == 0;
    }

    @Transactional
    public Map<String, Object> apply(Map<String, Object> body) {
        ParsedEvent ev = parse(body);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ticketKey", ev.ticketKey());
        out.put("provider", ev.provider());
        out.put("mappedStatus", ev.mappedCampaignStatus());
        out.put("assignee", ev.assignee());
        out.put("comment", ev.comment() == null ? null : truncate(ev.comment(), 200));
        if (ev.ticketKey() == null || ev.ticketKey().isBlank()) {
            out.put("matched", false);
            out.put("error", "ticketKey required");
            return out;
        }

        List<Map<String, Object>> campaigns = new ArrayList<>();
        for (RemediationCampaignEntity c : campaignRepository.findAll()) {
            if (c.getTicketKey() == null || !c.getTicketKey().equalsIgnoreCase(ev.ticketKey())) continue;
            if (ev.hasStatus()) {
                c.setStatus(ev.mappedCampaignStatus());
            }
            if (ev.assignee() != null && !ev.assignee().isBlank()) {
                c.setAssignee(ev.assignee());
            }
            if (ev.comment() != null && !ev.comment().isBlank()) {
                String hint = c.getPlaybookHint() == null ? "" : c.getPlaybookHint();
                String note = "[ticket-comment " + Instant.now() + "] " + truncate(ev.comment(), 500);
                c.setPlaybookHint(truncate((hint.isBlank() ? note : hint + " | " + note), 500));
            }
            c.setUpdatedAt(Instant.now());
            campaignRepository.save(c);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("campaignId", c.getId().toString());
            row.put("status", c.getStatus());
            row.put("assignee", c.getAssignee());
            campaigns.add(row);
        }
        out.put("campaigns", campaigns);

        List<Map<String, Object>> findings = new ArrayList<>();
        String needle = "Ticket " + ev.ticketKey();
        for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
            String rem = f.getRemediation() == null ? "" : f.getRemediation();
            if (!rem.contains(needle) && !rem.contains(ev.ticketKey())) continue;
            if (ev.closeFindings()) {
                f.setStatus(FindingStatus.FIXED);
            }
            if (ev.assignee() != null && !ev.assignee().isBlank()) {
                f.setAssignee(ev.assignee());
            }
            if (ev.comment() != null && !ev.comment().isBlank()) {
                f.setRemediation(truncate(rem + " | Comment: " + truncate(ev.comment(), 300), 4000));
            }
            if (ev.closeFindings() || (ev.assignee() != null && !ev.assignee().isBlank())
                    || (ev.comment() != null && !ev.comment().isBlank())) {
                findingRepository.save(f);
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("findingId", f.getId().toString());
            row.put("status", f.getStatus() == null ? null : f.getStatus().name());
            row.put("assignee", f.getAssignee());
            findings.add(row);
            if (findings.size() >= 40) break;
        }
        out.put("findings", findings);

        // Wave 66 — apply mapped custom fields from issue.fields
        Map<String, Object> customFields = extractIssueFields(body);
        Map<String, Object> fieldApply = jiraFieldMapService.applyInbound(
                ev.ticketKey(), customFields, null);
        out.put("customFields", fieldApply);

        out.put("matched", !campaigns.isEmpty() || !findings.isEmpty()
                || ((Number) fieldApply.getOrDefault("applied", 0)).intValue() > 0);
        out.put("cue", "Inbound ticket sync — status + comment + assignee (Wave 24)"
                + " + custom-field maps (Wave 66); not full Jira field catalog SaaS");
        String detail = ev.provider() + ":" + ev.mappedCampaignStatus()
                + " campaigns=" + campaigns.size() + " findings=" + findings.size()
                + " customFields=" + fieldApply.getOrDefault("applied", 0);
        if (ev.comment() != null && !ev.comment().isBlank()) {
            auditService.record("TICKET_COMMENT_SYNC", "webhook", "Ticket", ev.ticketKey(), detail);
        }
        if (ev.assignee() != null && !ev.assignee().isBlank()) {
            auditService.record("TICKET_ASSIGNEE_SYNC", "webhook", "Ticket", ev.ticketKey(),
                    ev.assignee());
        }
        auditService.record("TICKET_STATUS_SYNC", "webhook", "Ticket", ev.ticketKey(), detail);
        return out;
    }

    private static Map<String, Object> extractIssueFields(Map<String, Object> body) {
        if (body == null) return Map.of();
        Object issue = body.get("issue");
        if (issue instanceof Map<?, ?> issueMap) {
            Object fields = issueMap.get("fields");
            if (fields instanceof Map<?, ?> fieldMap) {
                Map<String, Object> out = new LinkedHashMap<>();
                for (Map.Entry<?, ?> e : fieldMap.entrySet()) {
                    if (e.getKey() != null) out.put(String.valueOf(e.getKey()), e.getValue());
                }
                return out;
            }
        }
        Object fields = body.get("fields");
        if (fields instanceof Map<?, ?> fieldMap) {
            Map<String, Object> out = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : fieldMap.entrySet()) {
                if (e.getKey() != null) out.put(String.valueOf(e.getKey()), e.getValue());
            }
            return out;
        }
        return Map.of();
    }

    private ParsedEvent parse(Map<String, Object> body) {
        if (body == null) body = Map.of();
        String key = str(body.get("ticketKey"));
        if (key.isBlank()) key = str(body.get("key"));
        if (key.isBlank()) key = str(body.get("issueKey"));
        String statusRaw = str(body.get("status"));
        String provider = str(body.get("provider"));
        if (provider.isBlank()) provider = "jira";
        String assignee = str(body.get("assignee"));
        String comment = str(body.get("comment"));
        if (comment.isBlank()) comment = str(body.get("commentBody"));

        Object issue = body.get("issue");
        if (issue instanceof Map<?, ?> issueMap) {
            if (key.isBlank()) key = str(issueMap.get("key"));
            Object fields = issueMap.get("fields");
            if (fields instanceof Map<?, ?> fieldMap) {
                Object st = fieldMap.get("status");
                if (st instanceof Map<?, ?> stMap && statusRaw.isBlank()) {
                    statusRaw = str(stMap.get("name"));
                    if (statusRaw.isBlank()) statusRaw = str(stMap.get("statusCategory"));
                }
                if (assignee.isBlank()) {
                    Object as = fieldMap.get("assignee");
                    if (as instanceof Map<?, ?> asMap) {
                        assignee = firstNonBlank(str(asMap.get("displayName")), str(asMap.get("emailAddress")),
                                str(asMap.get("name")));
                    } else {
                        assignee = str(as);
                    }
                }
            }
        }
        Object changelog = body.get("changelog");
        if (statusRaw.isBlank() && changelog instanceof Map<?, ?> cl) {
            Object items = cl.get("items");
            if (items instanceof List<?> list) {
                for (Object it : list) {
                    if (!(it instanceof Map<?, ?> m)) continue;
                    String field = str(m.get("field"));
                    if ("status".equalsIgnoreCase(field)) {
                        statusRaw = str(m.get("toString"));
                        if (statusRaw.isBlank()) statusRaw = str(m.get("to"));
                    }
                    if ("assignee".equalsIgnoreCase(field) && assignee.isBlank()) {
                        assignee = str(m.get("toString"));
                        if (assignee.isBlank()) assignee = str(m.get("to"));
                    }
                }
            }
        }
        Object commentObj = body.get("comment");
        if (comment.isBlank() && commentObj instanceof Map<?, ?> cm) {
            comment = str(cm.get("body"));
            if (comment.isBlank()) comment = str(cm.get("content"));
        }
        String webhookEvent = str(body.get("webhookEvent"));
        if (comment.isBlank() && webhookEvent.toLowerCase(Locale.ROOT).contains("comment")) {
            Object c = body.get("comment");
            if (c instanceof Map<?, ?> cm) comment = str(cm.get("body"));
        }

        boolean hasStatus = !statusRaw.isBlank();
        String mapped = hasStatus ? mapCampaignStatus(statusRaw) : "OPEN";
        boolean close = hasStatus && ("FIXED".equals(mapped) || "CLOSED".equals(mapped));
        return new ParsedEvent(key, provider.toLowerCase(Locale.ROOT), statusRaw, mapped, close,
                assignee.isBlank() ? null : assignee,
                comment.isBlank() ? null : comment,
                hasStatus);
    }

    static String mapCampaignStatus(String raw) {
        String s = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        if (s.isBlank()) return "OPEN";
        if (s.contains("done") || s.contains("closed") || s.contains("resolved")
                || s.contains("complete") || s.equals("fixed") || s.contains("cancel")) {
            return "FIXED";
        }
        if (s.contains("progress") || s.contains("review") || s.contains("develop")
                || s.contains("implement") || s.contains("working")) {
            return "IN_PROGRESS";
        }
        if (s.contains("open") || s.contains("to do") || s.contains("todo") || s.contains("backlog")
                || s.contains("new") || s.contains("triage")) {
            return "OPEN";
        }
        return raw.trim().toUpperCase(Locale.ROOT).replace(' ', '_');
    }

    private static String str(Object o) {
        return o == null ? "" : String.valueOf(o).trim();
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) return v;
        }
        return "";
    }

    private static String truncate(String s, int n) {
        if (s == null) return "";
        return s.length() <= n ? s : s.substring(0, n) + "…";
    }

    private record ParsedEvent(String ticketKey, String provider, String rawStatus,
                               String mappedCampaignStatus, boolean closeFindings,
                               String assignee, String comment, boolean hasStatus) {}
}
