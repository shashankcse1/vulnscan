package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 37 — Trivy-ignore / .vulnscanignore style rule. Wave 47 — expiry + scope. */
@Entity
@Table(name = "ignore_rules")
public class IgnoreRuleEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 32)
    private String kind = "CVE";
    @Column(nullable = false, length = 512)
    private String pattern;
    @Column(length = 512)
    private String reason;
    /** Wave 47 — longer governance justification (reason kept for back-compat). */
    @Column(length = 1024)
    private String justification;
    private Instant expiresAt;
    /** GLOBAL | REPO | PROJECT */
    @Column(length = 32)
    private String scopeType = "GLOBAL";
    @Column(length = 512)
    private String scopeValue;
    private Instant createdAt = Instant.now();
    @Column(length = 255)
    private String createdBy;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getKind() { return kind; }
    public void setKind(String kind) { this.kind = kind; }
    public String getPattern() { return pattern; }
    public void setPattern(String pattern) { this.pattern = pattern; }
    public String getReason() { return reason; }
    public void setReason(String reason) { this.reason = reason; }
    public String getJustification() { return justification; }
    public void setJustification(String justification) { this.justification = justification; }
    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }
    public String getScopeType() { return scopeType; }
    public void setScopeType(String scopeType) { this.scopeType = scopeType; }
    public String getScopeValue() { return scopeValue; }
    public void setScopeValue(String scopeValue) { this.scopeValue = scopeValue; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public String getCreatedBy() { return createdBy; }
    public void setCreatedBy(String createdBy) { this.createdBy = createdBy; }
}
