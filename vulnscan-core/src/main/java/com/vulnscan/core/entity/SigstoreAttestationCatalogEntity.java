package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 92 — Sigstore/SLSA attestation catalog row. */
@Entity
@Table(name = "sigstore_attestation_catalog")
public class SigstoreAttestationCatalogEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String name;
    @Column(length = 512)
    private String imageRef;
    @Column(length = 128)
    private String digest;
    @Column(length = 255)
    private String predicateType;
    @Column(length = 512)
    private String builderId;
    @Column(length = 128)
    private String payloadType;
    @Column(nullable = false)
    private int subjectCount = 0;
    @Column(length = 128)
    private String attestationSha256;
    @Column(nullable = false, length = 16384)
    private String attestationJson;
    private UUID applicationId;
    private UUID sbomId;
    private Boolean lastPassed;
    private Instant lastEvaluatedAt;
    @Column(nullable = false, length = 32)
    private String source = "SEED";
    private Instant syncedAt;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getImageRef() { return imageRef; }
    public void setImageRef(String imageRef) { this.imageRef = imageRef; }
    public String getDigest() { return digest; }
    public void setDigest(String digest) { this.digest = digest; }
    public String getPredicateType() { return predicateType; }
    public void setPredicateType(String predicateType) { this.predicateType = predicateType; }
    public String getBuilderId() { return builderId; }
    public void setBuilderId(String builderId) { this.builderId = builderId; }
    public String getPayloadType() { return payloadType; }
    public void setPayloadType(String payloadType) { this.payloadType = payloadType; }
    public int getSubjectCount() { return subjectCount; }
    public void setSubjectCount(int subjectCount) { this.subjectCount = subjectCount; }
    public String getAttestationSha256() { return attestationSha256; }
    public void setAttestationSha256(String attestationSha256) { this.attestationSha256 = attestationSha256; }
    public String getAttestationJson() { return attestationJson; }
    public void setAttestationJson(String attestationJson) { this.attestationJson = attestationJson; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
    public UUID getSbomId() { return sbomId; }
    public void setSbomId(UUID sbomId) { this.sbomId = sbomId; }
    public Boolean getLastPassed() { return lastPassed; }
    public void setLastPassed(Boolean lastPassed) { this.lastPassed = lastPassed; }
    public Instant getLastEvaluatedAt() { return lastEvaluatedAt; }
    public void setLastEvaluatedAt(Instant lastEvaluatedAt) { this.lastEvaluatedAt = lastEvaluatedAt; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getSyncedAt() { return syncedAt; }
    public void setSyncedAt(Instant syncedAt) { this.syncedAt = syncedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
