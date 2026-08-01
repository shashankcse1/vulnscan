package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 72 — Sonar-style Security Hotspot (review inbox row). */
@Entity
@Table(name = "security_hotspots")
public class SecurityHotspotEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 255)
    private String projectKey;
    @Column(nullable = false, length = 128)
    private String ruleKey;
    @Column(length = 512)
    private String message;
    @Column(nullable = false, length = 32)
    private String status = "TO_REVIEW";
    @Column(length = 32)
    private String resolution;
    @Column(length = 16)
    private String vulnerabilityProbability;
    @Column(length = 64)
    private String securityCategory;
    @Column(length = 1024)
    private String filePath;
    private Integer lineNumber;
    @Column(length = 32)
    private String language;
    @Column(length = 512)
    private String componentKey;
    @Column(length = 4096)
    private String findingIdsJson;
    private UUID scanJobId;
    private Instant reviewedAt;
    @Column(length = 255)
    private String reviewedBy;
    @Column(length = 512)
    private String reviewComment;
    @Column(nullable = false, length = 512)
    private String fingerprint;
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
    public String getProjectKey() { return projectKey; }
    public void setProjectKey(String projectKey) { this.projectKey = projectKey; }
    public String getRuleKey() { return ruleKey; }
    public void setRuleKey(String ruleKey) { this.ruleKey = ruleKey; }
    public String getMessage() { return message; }
    public void setMessage(String message) { this.message = message; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getResolution() { return resolution; }
    public void setResolution(String resolution) { this.resolution = resolution; }
    public String getVulnerabilityProbability() { return vulnerabilityProbability; }
    public void setVulnerabilityProbability(String vulnerabilityProbability) {
        this.vulnerabilityProbability = vulnerabilityProbability;
    }
    public String getSecurityCategory() { return securityCategory; }
    public void setSecurityCategory(String securityCategory) { this.securityCategory = securityCategory; }
    public String getFilePath() { return filePath; }
    public void setFilePath(String filePath) { this.filePath = filePath; }
    public Integer getLineNumber() { return lineNumber; }
    public void setLineNumber(Integer lineNumber) { this.lineNumber = lineNumber; }
    public String getLanguage() { return language; }
    public void setLanguage(String language) { this.language = language; }
    public String getComponentKey() { return componentKey; }
    public void setComponentKey(String componentKey) { this.componentKey = componentKey; }
    public String getFindingIdsJson() { return findingIdsJson; }
    public void setFindingIdsJson(String findingIdsJson) { this.findingIdsJson = findingIdsJson; }
    public UUID getScanJobId() { return scanJobId; }
    public void setScanJobId(UUID scanJobId) { this.scanJobId = scanJobId; }
    public Instant getReviewedAt() { return reviewedAt; }
    public void setReviewedAt(Instant reviewedAt) { this.reviewedAt = reviewedAt; }
    public String getReviewedBy() { return reviewedBy; }
    public void setReviewedBy(String reviewedBy) { this.reviewedBy = reviewedBy; }
    public String getReviewComment() { return reviewComment; }
    public void setReviewComment(String reviewComment) { this.reviewComment = reviewComment; }
    public String getFingerprint() { return fingerprint; }
    public void setFingerprint(String fingerprint) { this.fingerprint = fingerprint; }
    public String getRawJson() { return rawJson; }
    public void setRawJson(String rawJson) { this.rawJson = rawJson; }
    public Instant getLastSyncedAt() { return lastSyncedAt; }
    public void setLastSyncedAt(Instant lastSyncedAt) { this.lastSyncedAt = lastSyncedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
