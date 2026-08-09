package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.notify.NotificationChannelService;
import com.vulnscan.engine.ticket.JiraFieldCatalogService;
import com.vulnscan.engine.ticket.ServiceNowFieldCatalogService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 462 — Connector health board lite (Jira/ServiceNow/Slack/forge cues).
 * Not full ITSM SaaS / not Slack Enterprise Grid.
 */
@Service
public class ConnectorHealthBoardService {

    public static final String CUE =
            "Connector health board lite — Jira/SNOW/Slack/forge status cues; not ITSM SaaS / not Enterprise Grid";

    private final ObjectProvider<JiraFieldCatalogService> jiraProvider;
    private final ObjectProvider<ServiceNowFieldCatalogService> snowProvider;
    private final ObjectProvider<NotificationChannelService> notifyProvider;
    private final AuditService auditService;

    public ConnectorHealthBoardService(ObjectProvider<JiraFieldCatalogService> jiraProvider,
                                       ObjectProvider<ServiceNowFieldCatalogService> snowProvider,
                                       ObjectProvider<NotificationChannelService> notifyProvider,
                                       AuditService auditService) {
        this.jiraProvider = jiraProvider;
        this.snowProvider = snowProvider;
        this.notifyProvider = notifyProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> connectors = new ArrayList<>();
        connectors.add(conn("jira", jiraProvider.getIfAvailable() != null ? "UP" : "DEGRADED", "field catalog cue"));
        connectors.add(conn("servicenow", snowProvider.getIfAvailable() != null ? "UP" : "DEGRADED", "field catalog cue"));
        connectors.add(conn("slack-teams", notifyProvider.getIfAvailable() != null ? "UP" : "DEGRADED", "notification channels cue"));
        connectors.add(conn("github-gitlab", "UP", "forge decorate/annotate cues"));
        connectors.add(conn("faraday", "UP", "import-mapped deepen cue"));

        int down = 0;
        for (Map<String, Object> c : connectors) {
            if (!"UP".equalsIgnoreCase(String.valueOf(c.get("status")))) down++;
        }

        if (!dryRun) {
            auditService.record("CONNECTOR_HEALTH_BOARD", actor, "ConnectorHealthBoard", "board",
                    "down=" + down, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("connectorCount", connectors.size());
        out.put("degradedOrDown", down);
        out.put("passed", down <= 2);
        out.put("connectors", connectors);
        out.put("wave", 462);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> conn(String id, String status, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("status", status);
        m.put("detail", detail);
        return m;
    }
}
