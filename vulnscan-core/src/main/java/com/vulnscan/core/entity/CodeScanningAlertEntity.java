package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 65 — GitHub Code Scanning alert (inbox row). */
@Entity
@Table(name = "code_scanning_alerts")
public class CodeScanningAlertEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 255)
    private String ownerRepo;
    private Integer githubAlertNumber;
    @Column(length = 1024)
    private String githubAlertUrl;
    @Column(length = 255)
    private String ruleId;
    @Column(length = 32)
    private String ruleSeverity;
    @Column(length = 128)
    private String toolName;
    @Column(nullable = false, length = 32)
    private String state;
    @Column(length = 64)
    private String dismissedReason;
    @Column(length = 512)
    private String dismissedComment;
    private Instant dismissedAt;
    @Column(length = 255)
    private String dismissedBy;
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
    public String getRuleId() { return ruleId; }
    public void setRuleId(String ruleId) { this.ruleId = ruleId; }
    public String getRuleSeverity() { return ruleSeverity; }
    public void setRuleSeverity(String ruleSeverity) { this.ruleSeverity = ruleSeverity; }
    public String getToolName() { return toolName; }
    public void setToolName(String toolName) { this.toolName = toolName; }
    public String getState() { return state; }
    public void setState(String state) { this.state = state; }
    public String getDismissedReason() { return dismissedReason; }
    public void setDismissedReason(String dismissedReason) { this.dismissedReason = dismissedReason; }
    public String getDismissedComment() { return dismissedComment; }
    public void setDismissedComment(String dismissedComment) { this.dismissedComment = dismissedComment; }
    public Instant getDismissedAt() { return dismissedAt; }
    public void setDismissedAt(Instant dismissedAt) { this.dismissedAt = dismissedAt; }
    public String getDismissedBy() { return dismissedBy; }
    public void setDismissedBy(String dismissedBy) { this.dismissedBy = dismissedBy; }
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
