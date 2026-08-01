package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 58 — per-application baseline drift alert thresholds. */
@Entity
@Table(name = "baseline_drift_alerts")
public class BaselineDriftAlertEntity {
    @Id
    private UUID id;
    @Column(nullable = false)
    private UUID applicationId;
    private UUID baselineId;
    private UUID tenantId;
    private boolean enabled = true;
    private int maxNew;
    private int maxRegressed;
    @Column(length = 64)
    private String lastStatus;
    private Instant lastFiredAt;
    private Integer lastNew;
    private Integer lastRegressed;
    private Instant updatedAt = Instant.now();
    @Column(length = 255)
    private String updatedBy;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
    public UUID getBaselineId() { return baselineId; }
    public void setBaselineId(UUID baselineId) { this.baselineId = baselineId; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public int getMaxNew() { return maxNew; }
    public void setMaxNew(int maxNew) { this.maxNew = maxNew; }
    public int getMaxRegressed() { return maxRegressed; }
    public void setMaxRegressed(int maxRegressed) { this.maxRegressed = maxRegressed; }
    public String getLastStatus() { return lastStatus; }
    public void setLastStatus(String lastStatus) { this.lastStatus = lastStatus; }
    public Instant getLastFiredAt() { return lastFiredAt; }
    public void setLastFiredAt(Instant lastFiredAt) { this.lastFiredAt = lastFiredAt; }
    public Integer getLastNew() { return lastNew; }
    public void setLastNew(Integer lastNew) { this.lastNew = lastNew; }
    public Integer getLastRegressed() { return lastRegressed; }
    public void setLastRegressed(Integer lastRegressed) { this.lastRegressed = lastRegressed; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
    public String getUpdatedBy() { return updatedBy; }
    public void setUpdatedBy(String updatedBy) { this.updatedBy = updatedBy; }
}
