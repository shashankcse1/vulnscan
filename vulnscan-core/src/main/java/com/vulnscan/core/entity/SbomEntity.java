package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Lob;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "sboms")
public class SbomEntity {
    @Id
    private UUID id;
    private UUID scanJobId;
    @Column(nullable = false)
    private String target;
    @Column(nullable = false)
    private String format = "CycloneDX";
    @Lob
    @Column(nullable = false)
    private String content;
    /** Image digest when SBOM is for a container (sha256:…). */
    private String imageDigest;
    private UUID linkedAssetId;
    /** Wave 30 — Dependency-Track-style project link. */
    private UUID applicationId;
    /** Wave 32 — DT projectVersion at upload time. */
    @Column(length = 128)
    private String projectVersion;
    private Instant createdAt = Instant.now();
    private Instant lastReevalAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getScanJobId() { return scanJobId; }
    public void setScanJobId(UUID scanJobId) { this.scanJobId = scanJobId; }
    public String getTarget() { return target; }
    public void setTarget(String target) { this.target = target; }
    public String getFormat() { return format; }
    public void setFormat(String format) { this.format = format; }
    public String getContent() { return content; }
    public void setContent(String content) { this.content = content; }
    public String getImageDigest() { return imageDigest; }
    public void setImageDigest(String imageDigest) { this.imageDigest = imageDigest; }
    public UUID getLinkedAssetId() { return linkedAssetId; }
    public void setLinkedAssetId(UUID linkedAssetId) { this.linkedAssetId = linkedAssetId; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
    public String getProjectVersion() { return projectVersion; }
    public void setProjectVersion(String projectVersion) { this.projectVersion = projectVersion; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getLastReevalAt() { return lastReevalAt; }
    public void setLastReevalAt(Instant lastReevalAt) { this.lastReevalAt = lastReevalAt; }
}
