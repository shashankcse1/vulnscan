package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 85 — Harbor-style per-project tag retention policy. */
@Entity
@Table(name = "registry_retention_policies")
public class RegistryRetentionPolicyEntity {
    @Id
    private UUID id;
    @Column(nullable = false)
    private UUID projectId;
    @Column(nullable = false, length = 255)
    private String name;
    @Column(nullable = false)
    private boolean enabled = true;
    @Column(nullable = false)
    private int keepLastN = 10;
    @Column(nullable = false)
    private int keepDays = 30;
    @Column(nullable = false, length = 512)
    private String tagPattern = ".*";
    @Column(length = 512)
    private String excludePattern;
    @Column(nullable = false)
    private boolean alwaysKeepLatest = true;
    @Column(nullable = false, length = 32)
    private String source = "MANUAL";
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;
    @Column(length = 255)
    private String createdBy;
    private UUID tenantId;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getProjectId() { return projectId; }
    public void setProjectId(UUID projectId) { this.projectId = projectId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public int getKeepLastN() { return keepLastN; }
    public void setKeepLastN(int keepLastN) { this.keepLastN = keepLastN; }
    public int getKeepDays() { return keepDays; }
    public void setKeepDays(int keepDays) { this.keepDays = keepDays; }
    public String getTagPattern() { return tagPattern; }
    public void setTagPattern(String tagPattern) { this.tagPattern = tagPattern; }
    public String getExcludePattern() { return excludePattern; }
    public void setExcludePattern(String excludePattern) { this.excludePattern = excludePattern; }
    public boolean isAlwaysKeepLatest() { return alwaysKeepLatest; }
    public void setAlwaysKeepLatest(boolean alwaysKeepLatest) { this.alwaysKeepLatest = alwaysKeepLatest; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
    public String getCreatedBy() { return createdBy; }
    public void setCreatedBy(String createdBy) { this.createdBy = createdBy; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
}
