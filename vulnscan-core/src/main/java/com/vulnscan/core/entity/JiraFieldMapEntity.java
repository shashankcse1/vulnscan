package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 66 — Jira custom field map (vulnscan attr ↔ customfield_XXXXX). */
@Entity
@Table(name = "jira_field_maps")
public class JiraFieldMapEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String name;
    @Column(nullable = false, length = 32)
    private String provider = "jira";
    @Column(nullable = false, length = 128)
    private String sourcePath;
    @Column(nullable = false, length = 64)
    private String jiraFieldId;
    /** Wave 79 — optional bind to field catalog row. */
    private UUID catalogFieldId;
    @Column(length = 64)
    private String valueTransform;
    @Column(nullable = false, length = 32)
    private String direction = "BOTH";
    @Column(nullable = false)
    private boolean enabled = true;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;
    @Column(length = 255)
    private String createdBy;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getProvider() { return provider; }
    public void setProvider(String provider) { this.provider = provider; }
    public String getSourcePath() { return sourcePath; }
    public void setSourcePath(String sourcePath) { this.sourcePath = sourcePath; }
    public String getJiraFieldId() { return jiraFieldId; }
    public void setJiraFieldId(String jiraFieldId) { this.jiraFieldId = jiraFieldId; }
    public UUID getCatalogFieldId() { return catalogFieldId; }
    public void setCatalogFieldId(UUID catalogFieldId) { this.catalogFieldId = catalogFieldId; }
    public String getValueTransform() { return valueTransform; }
    public void setValueTransform(String valueTransform) { this.valueTransform = valueTransform; }
    public String getDirection() { return direction; }
    public void setDirection(String direction) { this.direction = direction; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
    public String getCreatedBy() { return createdBy; }
    public void setCreatedBy(String createdBy) { this.createdBy = createdBy; }
}
