package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 69 — GitHub Secret Scanning alert (inbox row; never stores secret plaintext). */
@Entity
@Table(name = "secret_scanning_alerts")
public class SecretScanningAlertEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 255)
    private String ownerRepo;
    private Integer githubAlertNumber;
    @Column(length = 1024)
    private String githubAlertUrl;
    @Column(length = 128)
    private String secretType;
    @Column(length = 255)
    private String secretTypeDisplayName;
    @Column(nullable = false, length = 32)
    private String state;
    @Column(length = 64)
    private String resolution;
    private Instant resolvedAt;
    @Column(length = 255)
    private String resolvedBy;
    @Column(length = 512)
    private String resolvedComment;
    @Column(length = 32)
    private String validity;
    @Column(length = 1024)
    private String locationPath;
    private Integer locationStartLine;
    @Column(length = 64)
    private String commitSha;
    @Column(length = 4096)
    private String findingIdsJson;
    private UUID scanJobId;
    @Column(length = 8192)
    private String rawJson;
    private Instant lastSyncedAt;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getOwnerRepo() { return ownerRepo; }
    public void setOwnerRepo(String ownerRepo) { this.ownerRepo = ownerRepo; }
    public Integer getGithubAlertNumber() { return githubAlertNumber; }
    public void setGithubAlertNumber(Integer githubAlertNumber) { this.githubAlertNumber = githubAlertNumber; }
    public String getGithubAlertUrl() { return githubAlertUrl; }
    public void setGithubAlertUrl(String githubAlertUrl) { this.githubAlertUrl = githubAlertUrl; }
    public String getSecretType() { return secretType; }
    public void setSecretType(String secretType) { this.secretType = secretType; }
    public String getSecretTypeDisplayName() { return secretTypeDisplayName; }
    public void setSecretTypeDisplayName(String secretTypeDisplayName) { this.secretTypeDisplayName = secretTypeDisplayName; }
    public String getState() { return state; }
    public void setState(String state) { this.state = state; }
    public String getResolution() { return resolution; }
    public void setResolution(String resolution) { this.resolution = resolution; }
    public Instant getResolvedAt() { return resolvedAt; }
    public void setResolvedAt(Instant resolvedAt) { this.resolvedAt = resolvedAt; }
    public String getResolvedBy() { return resolvedBy; }
    public void setResolvedBy(String resolvedBy) { this.resolvedBy = resolvedBy; }
    public String getResolvedComment() { return resolvedComment; }
    public void setResolvedComment(String resolvedComment) { this.resolvedComment = resolvedComment; }
    public String getValidity() { return validity; }
    public void setValidity(String validity) { this.validity = validity; }
    public String getLocationPath() { return locationPath; }
    public void setLocationPath(String locationPath) { this.locationPath = locationPath; }
    public Integer getLocationStartLine() { return locationStartLine; }
    public void setLocationStartLine(Integer locationStartLine) { this.locationStartLine = locationStartLine; }
    public String getCommitSha() { return commitSha; }
    public void setCommitSha(String commitSha) { this.commitSha = commitSha; }
    public String getFindingIdsJson() { return findingIdsJson; }
    public void setFindingIdsJson(String findingIdsJson) { this.findingIdsJson = findingIdsJson; }
    public UUID getScanJobId() { return scanJobId; }
    public void setScanJobId(UUID scanJobId) { this.scanJobId = scanJobId; }
    public String getRawJson() { return rawJson; }
    public void setRawJson(String rawJson) { this.rawJson = rawJson; }
    public Instant getLastSyncedAt() { return lastSyncedAt; }
    public void setLastSyncedAt(Instant lastSyncedAt) { this.lastSyncedAt = lastSyncedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
