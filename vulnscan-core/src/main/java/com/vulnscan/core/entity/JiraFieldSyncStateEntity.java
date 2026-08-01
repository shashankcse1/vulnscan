package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 66 — last applied value per ticket × field map. */
@Entity
@Table(name = "jira_field_sync_state")
public class JiraFieldSyncStateEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String ticketKey;
    @Column(nullable = false)
    private UUID fieldMapId;
    @Column(length = 1024)
    private String lastOutboundValue;
    @Column(length = 1024)
    private String lastInboundValue;
    private Instant lastSyncedAt;
    @Column(length = 64)
    private String lastStatus;
    @Column(length = 512)
    private String lastError;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getTicketKey() { return ticketKey; }
    public void setTicketKey(String ticketKey) { this.ticketKey = ticketKey; }
    public UUID getFieldMapId() { return fieldMapId; }
    public void setFieldMapId(UUID fieldMapId) { this.fieldMapId = fieldMapId; }
    public String getLastOutboundValue() { return lastOutboundValue; }
    public void setLastOutboundValue(String lastOutboundValue) { this.lastOutboundValue = lastOutboundValue; }
    public String getLastInboundValue() { return lastInboundValue; }
    public void setLastInboundValue(String lastInboundValue) { this.lastInboundValue = lastInboundValue; }
    public Instant getLastSyncedAt() { return lastSyncedAt; }
    public void setLastSyncedAt(Instant lastSyncedAt) { this.lastSyncedAt = lastSyncedAt; }
    public String getLastStatus() { return lastStatus; }
    public void setLastStatus(String lastStatus) { this.lastStatus = lastStatus; }
    public String getLastError() { return lastError; }
    public void setLastError(String lastError) { this.lastError = lastError; }
}
