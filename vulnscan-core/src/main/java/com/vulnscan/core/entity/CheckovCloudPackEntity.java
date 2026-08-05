package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 101 — Checkov / Bridgecrew remote policy pack catalog row. */
@Entity
@Table(name = "checkov_cloud_packs")
public class CheckovCloudPackEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String remoteId;
    @Column(nullable = false, length = 255)
    private String name;
    @Column(length = 255)
    private String slug;
    @Column(length = 1024)
    private String description;
    @Column(nullable = false, length = 32)
    private String engine = "CHECKOV";
    @Column(length = 1024)
    private String frameworksJson;
    @Column(length = 32)
    private String severity;
    @Column(nullable = false)
    private boolean softFail = false;
    private UUID applicationId;
    private UUID localRulesetId;
    @Column(nullable = false, length = 32)
    private String source = "SEED";
    @Column(length = 8192)
    private String rawJson;
    private Instant syncedAt;
    private Instant lastPulledAt;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getRemoteId() { return remoteId; }
    public void setRemoteId(String remoteId) { this.remoteId = remoteId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getSlug() { return slug; }
    public void setSlug(String slug) { this.slug = slug; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public String getEngine() { return engine; }
    public void setEngine(String engine) { this.engine = engine; }
    public String getFrameworksJson() { return frameworksJson; }
    public void setFrameworksJson(String frameworksJson) { this.frameworksJson = frameworksJson; }
    public String getSeverity() { return severity; }
    public void setSeverity(String severity) { this.severity = severity; }
    public boolean isSoftFail() { return softFail; }
    public void setSoftFail(boolean softFail) { this.softFail = softFail; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
    public UUID getLocalRulesetId() { return localRulesetId; }
    public void setLocalRulesetId(UUID localRulesetId) { this.localRulesetId = localRulesetId; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public String getRawJson() { return rawJson; }
    public void setRawJson(String rawJson) { this.rawJson = rawJson; }
    public Instant getSyncedAt() { return syncedAt; }
    public void setSyncedAt(Instant syncedAt) { this.syncedAt = syncedAt; }
    public Instant getLastPulledAt() { return lastPulledAt; }
    public void setLastPulledAt(Instant lastPulledAt) { this.lastPulledAt = lastPulledAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
