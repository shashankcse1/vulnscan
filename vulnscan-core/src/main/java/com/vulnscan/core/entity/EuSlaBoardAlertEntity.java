package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 171 — EU SLA board open-count / SLA / intake-abuse alert (lite digest cue). */
@Entity
@Table(name = "eu_sla_board_alerts")
public class EuSlaBoardAlertEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    /** OPEN_COUNT_RISE | CRITICAL_SLA | INTAKE_ABUSE */
    @Column(nullable = false, length = 32)
    private String alertType;
    private Integer previousOpenTotal;
    private Integer currentOpenTotal;
    @Column(nullable = false, length = 16)
    private String status = "OPEN";
    @Column(length = 2048)
    private String detail;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant ackedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getAlertType() { return alertType; }
    public void setAlertType(String alertType) { this.alertType = alertType; }
    public Integer getPreviousOpenTotal() { return previousOpenTotal; }
    public void setPreviousOpenTotal(Integer previousOpenTotal) { this.previousOpenTotal = previousOpenTotal; }
    public Integer getCurrentOpenTotal() { return currentOpenTotal; }
    public void setCurrentOpenTotal(Integer currentOpenTotal) { this.currentOpenTotal = currentOpenTotal; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getDetail() { return detail; }
    public void setDetail(String detail) { this.detail = detail; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getAckedAt() { return ackedAt; }
    public void setAckedAt(Instant ackedAt) { this.ackedAt = ackedAt; }
}
