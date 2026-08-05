package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 82 — GHAS push-protection policy catalog row. */
@Entity
@Table(name = "push_protection_policies")
public class PushProtectionPolicyEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 32)
    private String scope;
    @Column(length = 255)
    private String ownerOrg;
    @Column(length = 255)
    private String ownerRepo;
    private UUID applicationId;
    @Column(nullable = false)
    private boolean enabled = true;
    @Column(nullable = false, length = 32)
    private String mode = "BLOCK";
    @Column(length = 4096)
    private String patternIdsJson;
    @Column(nullable = false, length = 32)
    private String source = "SEED";
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getScope() { return scope; }
    public void setScope(String scope) { this.scope = scope; }
    public String getOwnerOrg() { return ownerOrg; }
    public void setOwnerOrg(String ownerOrg) { this.ownerOrg = ownerOrg; }
    public String getOwnerRepo() { return ownerRepo; }
    public void setOwnerRepo(String ownerRepo) { this.ownerRepo = ownerRepo; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public String getMode() { return mode; }
    public void setMode(String mode) { this.mode = mode; }
    public String getPatternIdsJson() { return patternIdsJson; }
    public void setPatternIdsJson(String patternIdsJson) { this.patternIdsJson = patternIdsJson; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
