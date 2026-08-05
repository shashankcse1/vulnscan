package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 111 — TruffleHog vulnerability DB mirror catalog row. */
@Entity
@Table(name = "trufflehog_sources")
public class TruffleHogSourceEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String remoteId;
    @Column(nullable = false, length = 255)
    private String name;
    @Column(length = 255)
    private String slug;
    @Column(nullable = false, length = 32)
    private String sourceType;
    @Column(length = 512)
    private String sourceUrl;
    @Column(length = 64)
    private String sourceVersion;
    @Column(length = 1024)
    private String description;
    @Column(nullable = false)
    private int detectorCount;
    private UUID applicationId;
    @Column(nullable = false, length = 32)
    private String source = "SEED";
    @Column(length = 4096)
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
    public String getSourceType() { return sourceType; }
    public void setSourceType(String sourceType) { this.sourceType = sourceType; }
    public String getSourceUrl() { return sourceUrl; }
    public void setSourceUrl(String sourceUrl) { this.sourceUrl = sourceUrl; }
    public String getSourceVersion() { return sourceVersion; }
    public void setSourceVersion(String sourceVersion) { this.sourceVersion = sourceVersion; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public int getDetectorCount() { return detectorCount; }
    public void setDetectorCount(int detectorCount) { this.detectorCount = detectorCount; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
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
