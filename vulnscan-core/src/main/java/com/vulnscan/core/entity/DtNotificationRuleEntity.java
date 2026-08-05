package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 81 — Dependency-Track notification rule catalog row. */
@Entity
@Table(name = "dt_notification_rules")
public class DtNotificationRuleEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(length = 64)
    private String dtRuleUuid;
    @Column(nullable = false, length = 255)
    private String name;
    @Column(length = 64)
    private String publisher;
    @Column(length = 64)
    private String scope;
    @Column(nullable = false, length = 64)
    private String triggerType;
    @Column(nullable = false)
    private boolean enabled = true;
    private UUID projectCatalogId;
    private UUID localChannelId;
    @Column(nullable = false, length = 32)
    private String source = "SEED";
    @Column(length = 8192)
    private String rawJson;
    private Instant syncedAt;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getDtRuleUuid() { return dtRuleUuid; }
    public void setDtRuleUuid(String dtRuleUuid) { this.dtRuleUuid = dtRuleUuid; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getPublisher() { return publisher; }
    public void setPublisher(String publisher) { this.publisher = publisher; }
    public String getScope() { return scope; }
    public void setScope(String scope) { this.scope = scope; }
    public String getTriggerType() { return triggerType; }
    public void setTriggerType(String triggerType) { this.triggerType = triggerType; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public UUID getProjectCatalogId() { return projectCatalogId; }
    public void setProjectCatalogId(UUID projectCatalogId) { this.projectCatalogId = projectCatalogId; }
    public UUID getLocalChannelId() { return localChannelId; }
    public void setLocalChannelId(UUID localChannelId) { this.localChannelId = localChannelId; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public String getRawJson() { return rawJson; }
    public void setRawJson(String rawJson) { this.rawJson = rawJson; }
    public Instant getSyncedAt() { return syncedAt; }
    public void setSyncedAt(Instant syncedAt) { this.syncedAt = syncedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
