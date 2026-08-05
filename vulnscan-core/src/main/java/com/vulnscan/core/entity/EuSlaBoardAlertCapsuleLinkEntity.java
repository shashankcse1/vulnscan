package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 176 — EU SLA board alert ↔ signed evidence capsule link. */
@Entity
@Table(name = "eu_sla_board_alert_capsule_links")
public class EuSlaBoardAlertCapsuleLinkEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false)
    private UUID alertId;
    @Column(nullable = false)
    private UUID capsuleId;
    @Column(length = 128)
    private String remoteId;
    @Column(nullable = false, length = 16)
    private String status = "LINKED";
    @Column(length = 2048)
    private String detail;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public UUID getAlertId() { return alertId; }
    public void setAlertId(UUID alertId) { this.alertId = alertId; }
    public UUID getCapsuleId() { return capsuleId; }
    public void setCapsuleId(UUID capsuleId) { this.capsuleId = capsuleId; }
    public String getRemoteId() { return remoteId; }
    public void setRemoteId(String remoteId) { this.remoteId = remoteId; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getDetail() { return detail; }
    public void setDetail(String detail) { this.detail = detail; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
