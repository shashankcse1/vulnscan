package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 197 — per-tenant data encryption key, stored wrapped under the master KEK. */
@Entity
@Table(name = "tenant_data_keys")
public class TenantDataKeyEntity {
    @Id
    private UUID id;
    @Column(nullable = false, unique = true)
    private UUID tenantId;
    @Column(nullable = false, length = 64)
    private String keyId;
    @Column(nullable = false, length = 512)
    private String wrappedDek;
    @Column(nullable = false, length = 64)
    private String wrapIv;
    @Column(nullable = false, length = 64)
    private String kekFingerprint;
    @Column(nullable = false, length = 16)
    private String status = "ACTIVE";
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getKeyId() { return keyId; }
    public void setKeyId(String keyId) { this.keyId = keyId; }
    public String getWrappedDek() { return wrappedDek; }
    public void setWrappedDek(String wrappedDek) { this.wrappedDek = wrappedDek; }
    public String getWrapIv() { return wrapIv; }
    public void setWrapIv(String wrapIv) { this.wrapIv = wrapIv; }
    public String getKekFingerprint() { return kekFingerprint; }
    public void setKekFingerprint(String kekFingerprint) { this.kekFingerprint = kekFingerprint; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
