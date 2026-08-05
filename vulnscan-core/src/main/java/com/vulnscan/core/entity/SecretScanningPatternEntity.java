package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 82 — GHAS custom secret-scanning pattern catalog row. */
@Entity
@Table(name = "secret_scanning_patterns")
public class SecretScanningPatternEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(length = 64)
    private String githubPatternId;
    @Column(nullable = false, length = 255)
    private String name;
    @Column(length = 128)
    private String secretType;
    @Column(nullable = false, length = 2048)
    private String regex;
    @Column(length = 1024)
    private String description;
    @Column(nullable = false)
    private boolean enabled = true;
    @Column(nullable = false)
    private boolean pushProtectionEnabled = true;
    @Column(length = 255)
    private String ownerOrg;
    private UUID applicationId;
    @Column(length = 255)
    private String ownerRepo;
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
    public String getGithubPatternId() { return githubPatternId; }
    public void setGithubPatternId(String githubPatternId) { this.githubPatternId = githubPatternId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getSecretType() { return secretType; }
    public void setSecretType(String secretType) { this.secretType = secretType; }
    public String getRegex() { return regex; }
    public void setRegex(String regex) { this.regex = regex; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public boolean isPushProtectionEnabled() { return pushProtectionEnabled; }
    public void setPushProtectionEnabled(boolean pushProtectionEnabled) {
        this.pushProtectionEnabled = pushProtectionEnabled;
    }
    public String getOwnerOrg() { return ownerOrg; }
    public void setOwnerOrg(String ownerOrg) { this.ownerOrg = ownerOrg; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
    public String getOwnerRepo() { return ownerRepo; }
    public void setOwnerRepo(String ownerRepo) { this.ownerRepo = ownerRepo; }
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
