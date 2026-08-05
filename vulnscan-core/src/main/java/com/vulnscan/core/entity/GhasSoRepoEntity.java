package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 104 — GitHub Security Overview per-repo rollup row. */
@Entity
@Table(name = "ghas_so_repos")
public class GhasSoRepoEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 255)
    private String ownerRepo;
    @Column(length = 255)
    private String orgLogin;
    private UUID applicationId;
    @Column(nullable = false)
    private int dependabotOpen;
    @Column(nullable = false)
    private int dependabotDismissed;
    @Column(nullable = false)
    private int codeScanningOpen;
    @Column(nullable = false)
    private int codeScanningDismissed;
    @Column(nullable = false)
    private int secretScanningOpen;
    @Column(nullable = false)
    private int secretScanningResolved;
    @Column(nullable = false)
    private int criticalCount;
    @Column(nullable = false)
    private int highCount;
    @Column(length = 2048)
    private String bySeverityJson;
    @Column(length = 2048)
    private String byStateJson;
    @Column(length = 2048)
    private String byAlertTypeJson;
    @Column(length = 2048)
    private String byEcosystemJson;
    @Column(length = 2048)
    private String bySecretTypeJson;
    @Column(nullable = false, length = 32)
    private String source = "SEED";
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
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
    public int getDependabotOpen() { return dependabotOpen; }
    public void setDependabotOpen(int dependabotOpen) { this.dependabotOpen = dependabotOpen; }
    public int getDependabotDismissed() { return dependabotDismissed; }
    public void setDependabotDismissed(int dependabotDismissed) { this.dependabotDismissed = dependabotDismissed; }
    public int getCodeScanningOpen() { return codeScanningOpen; }
    public void setCodeScanningOpen(int codeScanningOpen) { this.codeScanningOpen = codeScanningOpen; }
    public int getCodeScanningDismissed() { return codeScanningDismissed; }
    public void setCodeScanningDismissed(int codeScanningDismissed) { this.codeScanningDismissed = codeScanningDismissed; }
    public int getSecretScanningOpen() { return secretScanningOpen; }
    public void setSecretScanningOpen(int secretScanningOpen) { this.secretScanningOpen = secretScanningOpen; }
    public int getSecretScanningResolved() { return secretScanningResolved; }
    public void setSecretScanningResolved(int secretScanningResolved) { this.secretScanningResolved = secretScanningResolved; }
    public int getCriticalCount() { return criticalCount; }
    public void setCriticalCount(int criticalCount) { this.criticalCount = criticalCount; }
    public int getHighCount() { return highCount; }
    public void setHighCount(int highCount) { this.highCount = highCount; }
    public String getBySeverityJson() { return bySeverityJson; }
    public void setBySeverityJson(String bySeverityJson) { this.bySeverityJson = bySeverityJson; }
    public String getByStateJson() { return byStateJson; }
    public void setByStateJson(String byStateJson) { this.byStateJson = byStateJson; }
    public String getByAlertTypeJson() { return byAlertTypeJson; }
    public void setByAlertTypeJson(String byAlertTypeJson) { this.byAlertTypeJson = byAlertTypeJson; }
    public String getByEcosystemJson() { return byEcosystemJson; }
    public void setByEcosystemJson(String byEcosystemJson) { this.byEcosystemJson = byEcosystemJson; }
    public String getBySecretTypeJson() { return bySecretTypeJson; }
    public void setBySecretTypeJson(String bySecretTypeJson) { this.bySecretTypeJson = bySecretTypeJson; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getLastSyncedAt() { return lastSyncedAt; }
    public void setLastSyncedAt(Instant lastSyncedAt) { this.lastSyncedAt = lastSyncedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
