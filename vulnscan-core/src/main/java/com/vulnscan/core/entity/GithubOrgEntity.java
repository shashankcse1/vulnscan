package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 78 — GitHub org catalog for Dependabot multi-org lite. */
@Entity
@Table(name = "github_orgs")
public class GithubOrgEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 255)
    private String orgLogin;
    @Column(length = 255)
    private String displayName;
    @Column(nullable = false)
    private boolean enabled = true;
    @Column(nullable = false)
    private boolean autoPrEnabled = true;
    @Column(nullable = false)
    private boolean alertSyncEnabled = true;
    @Column(nullable = false)
    private int repoCount = 0;
    private Instant lastSyncedAt;
    @Column(length = 4096)
    private String rawJson;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getOrgLogin() { return orgLogin; }
    public void setOrgLogin(String orgLogin) { this.orgLogin = orgLogin; }
    public String getDisplayName() { return displayName; }
    public void setDisplayName(String displayName) { this.displayName = displayName; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public boolean isAutoPrEnabled() { return autoPrEnabled; }
    public void setAutoPrEnabled(boolean autoPrEnabled) { this.autoPrEnabled = autoPrEnabled; }
    public boolean isAlertSyncEnabled() { return alertSyncEnabled; }
    public void setAlertSyncEnabled(boolean alertSyncEnabled) { this.alertSyncEnabled = alertSyncEnabled; }
    public int getRepoCount() { return repoCount; }
    public void setRepoCount(int repoCount) { this.repoCount = repoCount; }
    public Instant getLastSyncedAt() { return lastSyncedAt; }
    public void setLastSyncedAt(Instant lastSyncedAt) { this.lastSyncedAt = lastSyncedAt; }
    public String getRawJson() { return rawJson; }
    public void setRawJson(String rawJson) { this.rawJson = rawJson; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
