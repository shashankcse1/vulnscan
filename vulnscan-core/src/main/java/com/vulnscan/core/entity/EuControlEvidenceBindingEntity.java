package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 181 — heuristic evidence binding linking a control to an artifact type/status. */
@Entity
@Table(name = "eu_control_evidence_bindings")
public class EuControlEvidenceBindingEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false)
    private UUID controlId;
    /** SBOM | DOC | CVD | NIS2_PACK | DORA_ROI | CAPSULE | PUBLIC_PORTAL */
    @Column(nullable = false, length = 32)
    private String artifactType;
    @Column(length = 255)
    private String artifactRef;
    /** PRESENT | EXPIRED | UNSIGNED | GAP */
    @Column(nullable = false, length = 16)
    private String status = "GAP";
    @Column(length = 2048)
    private String detail;
    /** Wave 209 — SHA-256 hex of pinned evidence content (capsule payloadHash or canonical presence). */
    @Column(length = 128)
    private String evidenceContentHash;
    private UUID capsuleId;
    private Instant hashedAt;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public UUID getControlId() { return controlId; }
    public void setControlId(UUID controlId) { this.controlId = controlId; }
    public String getArtifactType() { return artifactType; }
    public void setArtifactType(String artifactType) { this.artifactType = artifactType; }
    public String getArtifactRef() { return artifactRef; }
    public void setArtifactRef(String artifactRef) { this.artifactRef = artifactRef; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getDetail() { return detail; }
    public void setDetail(String detail) { this.detail = detail; }
    public String getEvidenceContentHash() { return evidenceContentHash; }
    public void setEvidenceContentHash(String evidenceContentHash) { this.evidenceContentHash = evidenceContentHash; }
    public UUID getCapsuleId() { return capsuleId; }
    public void setCapsuleId(UUID capsuleId) { this.capsuleId = capsuleId; }
    public Instant getHashedAt() { return hashedAt; }
    public void setHashedAt(Instant hashedAt) { this.hashedAt = hashedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
