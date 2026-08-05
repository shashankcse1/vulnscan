package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 83 — Faraday remote workspace catalog row. */
@Entity
@Table(name = "faraday_workspaces")
public class FaradayWorkspaceEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 64)
    private String faradayWorkspaceId;
    @Column(nullable = false, length = 255)
    private String name;
    @Column(length = 1024)
    private String description;
    @Column(nullable = false)
    private boolean active = true;
    private UUID applicationId;
    private Instant lastExportedAt;
    private Instant lastImportedAt;
    @Column(nullable = false)
    private int hostCount = 0;
    @Column(nullable = false)
    private int vulnCount = 0;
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
    public String getFaradayWorkspaceId() { return faradayWorkspaceId; }
    public void setFaradayWorkspaceId(String faradayWorkspaceId) { this.faradayWorkspaceId = faradayWorkspaceId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public boolean isActive() { return active; }
    public void setActive(boolean active) { this.active = active; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
    public Instant getLastExportedAt() { return lastExportedAt; }
    public void setLastExportedAt(Instant lastExportedAt) { this.lastExportedAt = lastExportedAt; }
    public Instant getLastImportedAt() { return lastImportedAt; }
    public void setLastImportedAt(Instant lastImportedAt) { this.lastImportedAt = lastImportedAt; }
    public int getHostCount() { return hostCount; }
    public void setHostCount(int hostCount) { this.hostCount = hostCount; }
    public int getVulnCount() { return vulnCount; }
    public void setVulnCount(int vulnCount) { this.vulnCount = vulnCount; }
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
