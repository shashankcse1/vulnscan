package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.ticket.JiraFieldCatalogService;
import com.vulnscan.engine.ticket.JiraFieldMapService;
import com.vulnscan.engine.ticket.ServiceNowFieldCatalogService;
import com.vulnscan.engine.ticket.TicketInboundSyncService;
import com.vulnscan.engine.ticket.TicketingService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.Map;
import java.util.UUID;

/**
 * Wave 17 — inbound ticket webhooks; Wave 24 — comment/assignee sync + outbound comment API.
 * Wave 66 — Jira custom-field maps + field sync + attachment stubs.
 * Wave 79 — Jira field catalog + attachment download cues.
 * Wave 87 — ServiceNow field catalog + thin maps.
 */
@RestController
@RequestMapping("/api/v1/integrations")
public class TicketInboundController {

    private final TicketInboundSyncService syncService;
    private final TicketingService ticketingService;
    private final JiraFieldMapService jiraFieldMapService;
    private final JiraFieldCatalogService jiraFieldCatalogService;
    private final ServiceNowFieldCatalogService serviceNowFieldCatalogService;

    public TicketInboundController(TicketInboundSyncService syncService,
                                   TicketingService ticketingService,
                                   JiraFieldMapService jiraFieldMapService,
                                   JiraFieldCatalogService jiraFieldCatalogService,
                                   ServiceNowFieldCatalogService serviceNowFieldCatalogService) {
        this.syncService = syncService;
        this.ticketingService = ticketingService;
        this.jiraFieldMapService = jiraFieldMapService;
        this.jiraFieldCatalogService = jiraFieldCatalogService;
        this.serviceNowFieldCatalogService = serviceNowFieldCatalogService;
    }

    @PostMapping("/jira/webhook")
    public Map<String, Object> jiraWebhook(@RequestBody(required = false) Map<String, Object> body,
                                           @RequestHeader(value = "X-VulnScan-Webhook-Secret", required = false)
                                           String secret) {
        return apply(body, secret);
    }

    @PostMapping("/tickets/webhook")
    public Map<String, Object> ticketWebhook(@RequestBody(required = false) Map<String, Object> body,
                                             @RequestHeader(value = "X-VulnScan-Webhook-Secret", required = false)
                                             String secret) {
        return apply(body, secret);
    }

    /** Wave 24 — push a comment to the external ticket (or record locally). */
    @PostMapping("/tickets/{key}/comment")
    public Map<String, Object> addComment(@PathVariable("key") String key,
                                          @RequestBody(required = false) Map<String, String> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, String> b = body == null ? Map.of() : body;
        return ticketingService.addComment(key, b.getOrDefault("body", b.get("comment")), b.get("provider"));
    }

    // --- Wave 66: Jira custom-field maps ---

    @GetMapping("/jira/field-maps")
    public Map<String, Object> listFieldMaps() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return jiraFieldMapService.list(AuthContext.tenantId());
    }

    @PostMapping("/jira/field-maps")
    public Map<String, Object> createFieldMap(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return jiraFieldMapService.create(body, AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/jira/field-maps/{id}")
    public Map<String, Object> getFieldMap(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return jiraFieldMapService.get(id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @PutMapping("/jira/field-maps/{id}")
    public Map<String, Object> updateFieldMap(@PathVariable("id") UUID id,
                                              @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return jiraFieldMapService.update(id, body, AuthContext.subject(), AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @DeleteMapping("/jira/field-maps/{id}")
    public Map<String, Object> deleteFieldMap(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return jiraFieldMapService.delete(id, AuthContext.subject(), AuthContext.tenantId());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @PostMapping("/jira/field-maps/preview")
    public Map<String, Object> previewFieldMaps(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return jiraFieldMapService.preview(body == null ? Map.of() : body, AuthContext.tenantId());
    }

    /** Wave 79 — field catalog */
    @GetMapping("/jira/field-catalog")
    public Map<String, Object> listFieldCatalog(@RequestParam(required = false) String q,
                                                @RequestParam(required = false) Boolean custom,
                                                @RequestParam(required = false) String type,
                                                @RequestParam(required = false) String projectKey,
                                                @RequestParam(defaultValue = "100") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return jiraFieldCatalogService.list(AuthContext.tenantId(), q, custom, type, projectKey, limit);
    }

    @GetMapping("/jira/field-catalog/{id}")
    public Map<String, Object> getFieldCatalog(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return jiraFieldCatalogService.get(id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @PostMapping("/jira/field-catalog/sync")
    public Map<String, Object> syncFieldCatalog(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return jiraFieldCatalogService.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/jira/field-maps/{id}/bind")
    public Map<String, Object> bindFieldMap(@PathVariable("id") UUID id,
                                            @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return jiraFieldCatalogService.bindMap(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    /** Wave 87 — ServiceNow field catalog */
    @GetMapping("/servicenow/field-catalog")
    public Map<String, Object> listSnowFieldCatalog(@RequestParam(required = false) String q,
                                                    @RequestParam(required = false) Boolean custom,
                                                    @RequestParam(required = false) String type,
                                                    @RequestParam(required = false) String tableName,
                                                    @RequestParam(defaultValue = "100") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return serviceNowFieldCatalogService.list(AuthContext.tenantId(), q, custom, type, tableName, limit);
    }

    @GetMapping("/servicenow/field-catalog/{id}")
    public Map<String, Object> getSnowFieldCatalog(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return serviceNowFieldCatalogService.get(id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @PostMapping("/servicenow/field-catalog/sync")
    public Map<String, Object> syncSnowFieldCatalog(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return serviceNowFieldCatalogService.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/servicenow/field-maps")
    public Map<String, Object> listSnowFieldMaps() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return serviceNowFieldCatalogService.listMaps(AuthContext.tenantId());
    }

    @PostMapping("/servicenow/field-maps")
    public Map<String, Object> createSnowFieldMap(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return serviceNowFieldCatalogService.createMap(body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/servicenow/field-maps/preview")
    public Map<String, Object> previewSnowFieldMaps(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return serviceNowFieldCatalogService.preview(body == null ? Map.of() : body, AuthContext.tenantId());
    }

    @PostMapping("/servicenow/field-maps/{id}/bind")
    public Map<String, Object> bindSnowFieldMap(@PathVariable("id") UUID id,
                                                @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return serviceNowFieldCatalogService.bindMap(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/servicenow/tickets/{key}/fields")
    public Map<String, Object> syncSnowFields(@PathVariable("key") String key,
                                              @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return serviceNowFieldCatalogService.syncFields(key, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/tickets/{key}/fields")
    public Map<String, Object> syncFields(@PathVariable("key") String key,
                                          @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return jiraFieldMapService.syncFields(key, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/tickets/{key}/fields/sync-state")
    public Map<String, Object> fieldSyncState(@PathVariable("key") String key) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return jiraFieldMapService.syncState(key);
    }

    @GetMapping("/tickets/{key}/attachments")
    public Map<String, Object> listAttachments(@PathVariable("key") String key) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return jiraFieldMapService.listAttachments(key);
    }

    @PostMapping("/tickets/{key}/attachments")
    public Map<String, Object> addAttachmentStub(@PathVariable("key") String key,
                                                 @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return jiraFieldMapService.addAttachmentStub(key, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/tickets/{key}/attachments/{id}")
    public Map<String, Object> getAttachment(@PathVariable("key") String key,
                                             @PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return jiraFieldMapService.getAttachment(key, id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    private Map<String, Object> apply(Map<String, Object> body, String secret) {
        if (syncService.secretConfigured() && !syncService.secretMatches(secret)) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid webhook secret");
        }
        return syncService.apply(body == null ? Map.of() : body);
    }
}
