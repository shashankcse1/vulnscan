package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 89 — ASM warehouse retention policy (CRUD over Wave 23 prune defaults). */
@Entity
@Table(name = "asm_retention_policies")
public class AsmRetentionPolicyEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false)
    private int retentionDays = 365;
    @Column(nullable = false)
    private boolean enabled = true;
    private Instant lastExecutedAt;
    @Column(nullable = false)
    private int lastDeleted = 0;
    @Column(length = 255)
    private String updatedBy;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public int getRetentionDays() { return retentionDays; }
    public void setRetentionDays(int retentionDays) { this.retentionDays = retentionDays; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public Instant getLastExecutedAt() { return lastExecutedAt; }
    public void setLastExecutedAt(Instant lastExecutedAt) { this.lastExecutedAt = lastExecutedAt; }
    public int getLastDeleted() { return lastDeleted; }
    public void setLastDeleted(int lastDeleted) { this.lastDeleted = lastDeleted; }
    public String getUpdatedBy() { return updatedBy; }
    public void setUpdatedBy(String updatedBy) { this.updatedBy = updatedBy; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
