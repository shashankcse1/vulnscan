package com.vulnscan.core.entity;

import com.vulnscan.core.domain.WaiverReasonCode;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "suppressions")
public class SuppressionEntity {
    @Id
    private UUID id;
    @Column(nullable = false, length = 128)
    private String fingerprint;
    @Column(nullable = false, length = 1024)
    private String reason;
    @Enumerated(EnumType.STRING)
    @Column(length = 64)
    private WaiverReasonCode reasonCode = WaiverReasonCode.ACCEPTED_RISK;
    private String ticket;
    private Instant expiresOn;
    /** Wave 40 — idempotent expire-sweep webhook stamp. */
    private Instant expiredNotifiedAt;
    private Instant createdAt = Instant.now();
    private String createdBy;
    /** Wave 33 — PENDING | APPROVED | REJECTED (dual-control). */
    @Column(length = 32)
    private String status = "APPROVED";
    private String approvedBy;
    private Instant approvedAt;
    private UUID tenantId;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public String getFingerprint() { return fingerprint; }
    public void setFingerprint(String fingerprint) { this.fingerprint = fingerprint; }
    public String getReason() { return reason; }
    public void setReason(String reason) { this.reason = reason; }
    public WaiverReasonCode getReasonCode() { return reasonCode; }
    public void setReasonCode(WaiverReasonCode reasonCode) { this.reasonCode = reasonCode; }
    public String getTicket() { return ticket; }
    public void setTicket(String ticket) { this.ticket = ticket; }
    public Instant getExpiresOn() { return expiresOn; }
    public void setExpiresOn(Instant expiresOn) { this.expiresOn = expiresOn; }
    public Instant getExpiredNotifiedAt() { return expiredNotifiedAt; }
    public void setExpiredNotifiedAt(Instant expiredNotifiedAt) { this.expiredNotifiedAt = expiredNotifiedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public String getCreatedBy() { return createdBy; }
    public void setCreatedBy(String createdBy) { this.createdBy = createdBy; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getApprovedBy() { return approvedBy; }
    public void setApprovedBy(String approvedBy) { this.approvedBy = approvedBy; }
    public Instant getApprovedAt() { return approvedAt; }
    public void setApprovedAt(Instant approvedAt) { this.approvedAt = approvedAt; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
}
