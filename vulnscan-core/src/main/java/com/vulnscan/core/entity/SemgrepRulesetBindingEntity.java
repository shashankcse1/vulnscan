package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 67 — application ↔ Semgrep ruleset binding. */
@Entity
@Table(name = "semgrep_ruleset_bindings")
public class SemgrepRulesetBindingEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false)
    private UUID applicationId;
    @Column(nullable = false)
    private UUID rulesetId;
    @Column(nullable = false)
    private int priority = 100;
    @Column(nullable = false)
    private boolean enabled = true;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    @Column(length = 255)
    private String createdBy;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
    public UUID getRulesetId() { return rulesetId; }
    public void setRulesetId(UUID rulesetId) { this.rulesetId = rulesetId; }
    public int getPriority() { return priority; }
    public void setPriority(int priority) { this.priority = priority; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public String getCreatedBy() { return createdBy; }
    public void setCreatedBy(String createdBy) { this.createdBy = createdBy; }
}
