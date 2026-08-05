package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 137 — signed auditor evidence capsule row. */
@Entity
@Table(name = "evidence_capsules")
public class EvidenceCapsuleEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(length = 128)
    private String remoteId;
    @Column(nullable = false, length = 32)
    private String capsuleType;
    @Column(nullable = false, length = 255)
    private String title;
    @Column(nullable = false, length = 32)
    private String status = "DRAFT";
    @Column(nullable = false, length = 64)
    private String payloadHash;
    @Column(nullable = false, length = 32)
    private String signatureAlg;
    @Column(nullable = false, length = 512)
    private String signatureBase64;
    @Column(nullable = false, length = 128)
    private String publicKeyId;
    @Column(length = 16384)
    private String payloadJson;
    @Column(nullable = false, length = 32)
    private String source = "SEED";
    private Instant sealedAt;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getRemoteId() { return remoteId; }
    public void setRemoteId(String remoteId) { this.remoteId = remoteId; }
    public String getCapsuleType() { return capsuleType; }
    public void setCapsuleType(String capsuleType) { this.capsuleType = capsuleType; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getPayloadHash() { return payloadHash; }
    public void setPayloadHash(String payloadHash) { this.payloadHash = payloadHash; }
    public String getSignatureAlg() { return signatureAlg; }
    public void setSignatureAlg(String signatureAlg) { this.signatureAlg = signatureAlg; }
    public String getSignatureBase64() { return signatureBase64; }
    public void setSignatureBase64(String signatureBase64) { this.signatureBase64 = signatureBase64; }
    public String getPublicKeyId() { return publicKeyId; }
    public void setPublicKeyId(String publicKeyId) { this.publicKeyId = publicKeyId; }
    public String getPayloadJson() { return payloadJson; }
    public void setPayloadJson(String payloadJson) { this.payloadJson = payloadJson; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getSealedAt() { return sealedAt; }
    public void setSealedAt(Instant sealedAt) { this.sealedAt = sealedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
