package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 147 — CRA product support-period expiry watch (lite digest cue). */
@Entity
@Table(name = "cra_support_watches")
public class CraSupportWatchEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String productRemoteId;
    @Column(nullable = false, length = 255)
    private String productName;
    private Instant supportPeriodEnd;
    @Column(nullable = false, length = 16)
    private String watchStatus = "OPEN";
    @Column(nullable = false, length = 16)
    private String severity;
    private Integer daysRemaining;
    @Column(length = 2048)
    private String detail;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;
    private Instant ackedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getProductRemoteId() { return productRemoteId; }
    public void setProductRemoteId(String productRemoteId) { this.productRemoteId = productRemoteId; }
    public String getProductName() { return productName; }
    public void setProductName(String productName) { this.productName = productName; }
    public Instant getSupportPeriodEnd() { return supportPeriodEnd; }
    public void setSupportPeriodEnd(Instant supportPeriodEnd) { this.supportPeriodEnd = supportPeriodEnd; }
    public String getWatchStatus() { return watchStatus; }
    public void setWatchStatus(String watchStatus) { this.watchStatus = watchStatus; }
    public String getSeverity() { return severity; }
    public void setSeverity(String severity) { this.severity = severity; }
    public Integer getDaysRemaining() { return daysRemaining; }
    public void setDaysRemaining(Integer daysRemaining) { this.daysRemaining = daysRemaining; }
    public String getDetail() { return detail; }
    public void setDetail(String detail) { this.detail = detail; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
    public Instant getAckedAt() { return ackedAt; }
    public void setAckedAt(Instant ackedAt) { this.ackedAt = ackedAt; }
}
