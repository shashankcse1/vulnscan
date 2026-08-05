package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 137 — evidence capsule signing key (lab / env-backed). */
@Entity
@Table(name = "evidence_signing_keys")
public class EvidenceSigningKeyEntity {
    @Id
    private UUID id;
    @Column(nullable = false, length = 128)
    private String keyId;
    @Column(nullable = false, length = 32)
    private String alg;
    @Column(length = 2048)
    private String publicKeyPem;
    @Column(length = 64)
    private String secretFingerprint;
    /** Internal only — never returned via API. */
    @Column(length = 4096)
    private String keyMaterial;
    @Column(nullable = false)
    private boolean active = true;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public String getKeyId() { return keyId; }
    public void setKeyId(String keyId) { this.keyId = keyId; }
    public String getAlg() { return alg; }
    public void setAlg(String alg) { this.alg = alg; }
    public String getPublicKeyPem() { return publicKeyPem; }
    public void setPublicKeyPem(String publicKeyPem) { this.publicKeyPem = publicKeyPem; }
    public String getSecretFingerprint() { return secretFingerprint; }
    public void setSecretFingerprint(String secretFingerprint) { this.secretFingerprint = secretFingerprint; }
    public String getKeyMaterial() { return keyMaterial; }
    public void setKeyMaterial(String keyMaterial) { this.keyMaterial = keyMaterial; }
    public boolean isActive() { return active; }
    public void setActive(boolean active) { this.active = active; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
