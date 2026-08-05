package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 134 — DORA Register of Information ICT third-party entry (RoI lite). */
@Entity
@Table(name = "dora_roi_entries")
public class DoraRoiEntryEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String remoteId;
    @Column(nullable = false, length = 255)
    private String providerName;
    @Column(nullable = false, length = 255)
    private String serviceName;
    @Column(nullable = false, length = 32)
    private String functionType;
    @Column(nullable = false, length = 32)
    private String ictServiceType;
    @Column(length = 128)
    private String dataLocation;
    private Instant contractEnd;
    @Column(nullable = false)
    private boolean exitPlanPresent;
    @Column(nullable = false, length = 32)
    private String substitutability;
    @Column(nullable = false, length = 32)
    private String riskRating;
    private UUID applicationId;
    private UUID msspCustomerId;
    @Column(nullable = false, length = 32)
    private String status = "DRAFT";
    @Column(nullable = false, length = 32)
    private String source = "SEED";
    @Column(length = 1024)
    private String notes;
    @Column(length = 4096)
    private String rawJson;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getRemoteId() { return remoteId; }
    public void setRemoteId(String remoteId) { this.remoteId = remoteId; }
    public String getProviderName() { return providerName; }
    public void setProviderName(String providerName) { this.providerName = providerName; }
    public String getServiceName() { return serviceName; }
    public void setServiceName(String serviceName) { this.serviceName = serviceName; }
    public String getFunctionType() { return functionType; }
    public void setFunctionType(String functionType) { this.functionType = functionType; }
    public String getIctServiceType() { return ictServiceType; }
    public void setIctServiceType(String ictServiceType) { this.ictServiceType = ictServiceType; }
    public String getDataLocation() { return dataLocation; }
    public void setDataLocation(String dataLocation) { this.dataLocation = dataLocation; }
    public Instant getContractEnd() { return contractEnd; }
    public void setContractEnd(Instant contractEnd) { this.contractEnd = contractEnd; }
    public boolean isExitPlanPresent() { return exitPlanPresent; }
    public void setExitPlanPresent(boolean exitPlanPresent) { this.exitPlanPresent = exitPlanPresent; }
    public String getSubstitutability() { return substitutability; }
    public void setSubstitutability(String substitutability) { this.substitutability = substitutability; }
    public String getRiskRating() { return riskRating; }
    public void setRiskRating(String riskRating) { this.riskRating = riskRating; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
    public UUID getMsspCustomerId() { return msspCustomerId; }
    public void setMsspCustomerId(UUID msspCustomerId) { this.msspCustomerId = msspCustomerId; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public String getNotes() { return notes; }
    public void setNotes(String notes) { this.notes = notes; }
    public String getRawJson() { return rawJson; }
    public void setRawJson(String rawJson) { this.rawJson = rawJson; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
