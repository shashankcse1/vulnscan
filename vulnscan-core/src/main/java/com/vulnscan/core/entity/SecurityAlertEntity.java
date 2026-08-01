package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 63 — Dependabot security alert (inbox row). */
@Entity
@Table(name = "security_alerts")
public class SecurityAlertEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 255)
    private String ownerRepo;
    /** Wave 78 — denormalized org login (left of owner_repo). */
    @Column(length = 255)
    private String orgLogin;
    private Integer githubAlertNumber;
    @Column(length = 1024)
    private String githubAlertUrl;
    @Column(length = 64)
    private String ghsaId;
    @Column(length = 64)
    private String cveId;
    @Column(length = 512)
    private String packageName;
    @Column(length = 64)
    private String ecosystem;
    @Column(length = 32)
    private String severity;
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
    private String manifestPath;
    @Column(length = 255)
    private String vulnerableRange;
    @Column(length = 128)
    private String firstPatched;
    @Column(length = 4096)
    private String findingIdsJson;
    private UUID fixPrId;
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
    public String getOrgLogin() { return orgLogin; }
    public void setOrgLogin(String orgLogin) { this.orgLogin = orgLogin; }
    public Integer getGithubAlertNumber() { return githubAlertNumber; }
    public void setGithubAlertNumber(Integer githubAlertNumber) { this.githubAlertNumber = githubAlertNumber; }
    public String getGithubAlertUrl() { return githubAlertUrl; }
    public void setGithubAlertUrl(String githubAlertUrl) { this.githubAlertUrl = githubAlertUrl; }
    public String getGhsaId() { return ghsaId; }
    public void setGhsaId(String ghsaId) { this.ghsaId = ghsaId; }
    public String getCveId() { return cveId; }
    public void setCveId(String cveId) { this.cveId = cveId; }
    public String getPackageName() { return packageName; }
    public void setPackageName(String packageName) { this.packageName = packageName; }
    public String getEcosystem() { return ecosystem; }
    public void setEcosystem(String ecosystem) { this.ecosystem = ecosystem; }
    public String getSeverity() { return severity; }
    public void setSeverity(String severity) { this.severity = severity; }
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
    public String getManifestPath() { return manifestPath; }
    public void setManifestPath(String manifestPath) { this.manifestPath = manifestPath; }
    public String getVulnerableRange() { return vulnerableRange; }
    public void setVulnerableRange(String vulnerableRange) { this.vulnerableRange = vulnerableRange; }
    public String getFirstPatched() { return firstPatched; }
    public void setFirstPatched(String firstPatched) { this.firstPatched = firstPatched; }
    public String getFindingIdsJson() { return findingIdsJson; }
    public void setFindingIdsJson(String findingIdsJson) { this.findingIdsJson = findingIdsJson; }
    public UUID getFixPrId() { return fixPrId; }
    public void setFixPrId(UUID fixPrId) { this.fixPrId = fixPrId; }
    public String getRawJson() { return rawJson; }
    public void setRawJson(String rawJson) { this.rawJson = rawJson; }
    public Instant getLastSyncedAt() { return lastSyncedAt; }
    public void setLastSyncedAt(Instant lastSyncedAt) { this.lastSyncedAt = lastSyncedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
