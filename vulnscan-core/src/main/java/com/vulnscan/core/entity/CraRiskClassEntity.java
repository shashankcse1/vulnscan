package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 161 — CRA product risk-class / CE marking cue catalog row. */
@Entity
@Table(name = "cra_risk_classes")
public class CraRiskClassEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String productRemoteId;
    @Column(nullable = false, length = 32)
    private String riskClass = "DEFAULT";
    @Column(nullable = false)
    private boolean ceMarking = false;
    @Column(length = 512)
    private String intendedUseCue;
    @Column(length = 4096)
    private String standardsJson;
    @Column(nullable = false, length = 32)
    private String status = "DRAFT";
    @Column(length = 4096)
    private String detailJson;
    @Column(nullable = false, length = 32)
    private String source = "SYNC";
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getProductRemoteId() { return productRemoteId; }
    public void setProductRemoteId(String productRemoteId) { this.productRemoteId = productRemoteId; }
    public String getRiskClass() { return riskClass; }
    public void setRiskClass(String riskClass) { this.riskClass = riskClass; }
    public boolean isCeMarking() { return ceMarking; }
    public void setCeMarking(boolean ceMarking) { this.ceMarking = ceMarking; }
    public String getIntendedUseCue() { return intendedUseCue; }
    public void setIntendedUseCue(String intendedUseCue) { this.intendedUseCue = intendedUseCue; }
    public String getStandardsJson() { return standardsJson; }
    public void setStandardsJson(String standardsJson) { this.standardsJson = standardsJson; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getDetailJson() { return detailJson; }
    public void setDetailJson(String detailJson) { this.detailJson = detailJson; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
