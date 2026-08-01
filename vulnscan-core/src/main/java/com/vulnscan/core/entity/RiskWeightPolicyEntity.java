package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 53 — tenant-configurable RiskScorer weights. */
@Entity
@Table(name = "risk_weight_policies")
public class RiskWeightPolicyEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 64)
    private String name = "default";
    private double exposurePublic = 1.4;
    private double exposureInternal = 1.0;
    private double exposureUnknown = 1.1;
    private double kevBoost = 1.5;
    private double epssMaxBoost = 0.5;
    private double reachable = 1.2;
    private double agentGapCategory = 1.25;
    private double agentGapTag = 1.2;
    private double criticalityBase = 0.75;
    private double criticalityStep = 0.1;
    private Instant updatedAt = Instant.now();
    @Column(length = 255)
    private String updatedBy;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public double getExposurePublic() { return exposurePublic; }
    public void setExposurePublic(double exposurePublic) { this.exposurePublic = exposurePublic; }
    public double getExposureInternal() { return exposureInternal; }
    public void setExposureInternal(double exposureInternal) { this.exposureInternal = exposureInternal; }
    public double getExposureUnknown() { return exposureUnknown; }
    public void setExposureUnknown(double exposureUnknown) { this.exposureUnknown = exposureUnknown; }
    public double getKevBoost() { return kevBoost; }
    public void setKevBoost(double kevBoost) { this.kevBoost = kevBoost; }
    public double getEpssMaxBoost() { return epssMaxBoost; }
    public void setEpssMaxBoost(double epssMaxBoost) { this.epssMaxBoost = epssMaxBoost; }
    public double getReachable() { return reachable; }
    public void setReachable(double reachable) { this.reachable = reachable; }
    public double getAgentGapCategory() { return agentGapCategory; }
    public void setAgentGapCategory(double agentGapCategory) { this.agentGapCategory = agentGapCategory; }
    public double getAgentGapTag() { return agentGapTag; }
    public void setAgentGapTag(double agentGapTag) { this.agentGapTag = agentGapTag; }
    public double getCriticalityBase() { return criticalityBase; }
    public void setCriticalityBase(double criticalityBase) { this.criticalityBase = criticalityBase; }
    public double getCriticalityStep() { return criticalityStep; }
    public void setCriticalityStep(double criticalityStep) { this.criticalityStep = criticalityStep; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
    public String getUpdatedBy() { return updatedBy; }
    public void setUpdatedBy(String updatedBy) { this.updatedBy = updatedBy; }
}
