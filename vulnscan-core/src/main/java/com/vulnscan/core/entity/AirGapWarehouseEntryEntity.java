package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 189 — signed air-gap bundle stored on the local warehouse filesystem. */
@Entity
@Table(name = "airgap_warehouse_entries")
public class AirGapWarehouseEntryEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 1024)
    private String path;
    @Column(nullable = false, length = 128)
    private String manifestHash;
    @Column(length = 1024)
    private String signature;
    @Column(nullable = false)
    private int domainCount;
    @Column(nullable = false)
    private boolean active;
    @Column(length = 2048)
    private String detail;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getPath() { return path; }
    public void setPath(String path) { this.path = path; }
    public String getManifestHash() { return manifestHash; }
    public void setManifestHash(String manifestHash) { this.manifestHash = manifestHash; }
    public String getSignature() { return signature; }
    public void setSignature(String signature) { this.signature = signature; }
    public int getDomainCount() { return domainCount; }
    public void setDomainCount(int domainCount) { this.domainCount = domainCount; }
    public boolean isActive() { return active; }
    public void setActive(boolean active) { this.active = active; }
    public String getDetail() { return detail; }
    public void setDetail(String detail) { this.detail = detail; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
