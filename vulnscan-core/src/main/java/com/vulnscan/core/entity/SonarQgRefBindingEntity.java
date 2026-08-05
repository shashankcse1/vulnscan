package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 94 — Sonar QG branch/PR ref binding. */
@Entity
@Table(name = "sonar_qg_ref_bindings")
public class SonarQgRefBindingEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false)
    private UUID catalogId;
    private UUID applicationId;
    @Column(nullable = false, length = 255)
    private String sonarProjectKey;
    @Column(nullable = false, length = 32)
    private String refType;
    @Column(nullable = false, length = 255)
    private String refName;
    @Column(nullable = false)
    private boolean enabled = true;
    @Column(length = 32)
    private String lastStatus;
    private Instant lastStatusAt;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public UUID getCatalogId() { return catalogId; }
    public void setCatalogId(UUID catalogId) { this.catalogId = catalogId; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
    public String getSonarProjectKey() { return sonarProjectKey; }
    public void setSonarProjectKey(String sonarProjectKey) { this.sonarProjectKey = sonarProjectKey; }
    public String getRefType() { return refType; }
    public void setRefType(String refType) { this.refType = refType; }
    public String getRefName() { return refName; }
    public void setRefName(String refName) { this.refName = refName; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public String getLastStatus() { return lastStatus; }
    public void setLastStatus(String lastStatus) { this.lastStatus = lastStatus; }
    public Instant getLastStatusAt() { return lastStatusAt; }
    public void setLastStatusAt(Instant lastStatusAt) { this.lastStatusAt = lastStatusAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
