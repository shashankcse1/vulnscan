package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 93 — persisted SSO session (token hash only; not a full IdP). */
@Entity
@Table(name = "sso_sessions")
public class SsoSessionEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 64)
    private String tokenSha256;
    @Column(nullable = false, length = 255)
    private String subject;
    @Column(nullable = false, length = 32)
    private String role;
    @Column(nullable = false, length = 16)
    private String protocol = "UNKNOWN";
    @Column(length = 512)
    private String issuer;
    @Column(nullable = false)
    private Instant issuedAt = Instant.now();
    @Column(nullable = false)
    private Instant expiresAt;
    private Instant revokedAt;
    @Column(length = 512)
    private String revokeReason;
    @Column(length = 255)
    private String revokeActor;
    @Column(nullable = false)
    private boolean seed = false;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getTokenSha256() { return tokenSha256; }
    public void setTokenSha256(String tokenSha256) { this.tokenSha256 = tokenSha256; }
    public String getSubject() { return subject; }
    public void setSubject(String subject) { this.subject = subject; }
    public String getRole() { return role; }
    public void setRole(String role) { this.role = role; }
    public String getProtocol() { return protocol; }
    public void setProtocol(String protocol) { this.protocol = protocol; }
    public String getIssuer() { return issuer; }
    public void setIssuer(String issuer) { this.issuer = issuer; }
    public Instant getIssuedAt() { return issuedAt; }
    public void setIssuedAt(Instant issuedAt) { this.issuedAt = issuedAt; }
    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }
    public Instant getRevokedAt() { return revokedAt; }
    public void setRevokedAt(Instant revokedAt) { this.revokedAt = revokedAt; }
    public String getRevokeReason() { return revokeReason; }
    public void setRevokeReason(String revokeReason) { this.revokeReason = revokeReason; }
    public String getRevokeActor() { return revokeActor; }
    public void setRevokeActor(String revokeActor) { this.revokeActor = revokeActor; }
    public boolean isSeed() { return seed; }
    public void setSeed(boolean seed) { this.seed = seed; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public boolean isActive() {
        return revokedAt == null && expiresAt != null && Instant.now().isBefore(expiresAt);
    }
}
