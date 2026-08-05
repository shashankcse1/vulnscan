package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 111 — TruffleHog advisory catalog entry. */
@Entity
@Table(name = "trufflehog_detectors")
public class TruffleHogDetectorEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    private UUID sourceId;
    @Column(nullable = false, length = 128)
    private String remoteId;
    @Column(nullable = false, length = 128)
    private String detectorId;
    @Column(length = 255)
    private String includeFilter;
    @Column(length = 64)
    private String tags;
    @Column(length = 32)
    private String severity;
    @Column(length = 128)
    private String verifiedCue;
    @Column(length = 512)
    private String title;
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
    public UUID getSourceId() { return sourceId; }
    public void setSourceId(UUID sourceId) { this.sourceId = sourceId; }
    public String getRemoteId() { return remoteId; }
    public void setRemoteId(String remoteId) { this.remoteId = remoteId; }
    public String getDetectorId() { return detectorId; }
    public void setDetectorId(String detectorId) { this.detectorId = detectorId; }
    public String getIncludeFilter() { return includeFilter; }
    public void setIncludeFilter(String includeFilter) { this.includeFilter = includeFilter; }
    public String getTags() { return tags; }
    public void setTags(String tags) { this.tags = tags; }
    public String getSeverity() { return severity; }
    public void setSeverity(String severity) { this.severity = severity; }
    public String getVerifiedCue() { return verifiedCue; }
    public void setVerifiedCue(String verifiedCue) { this.verifiedCue = verifiedCue; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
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
