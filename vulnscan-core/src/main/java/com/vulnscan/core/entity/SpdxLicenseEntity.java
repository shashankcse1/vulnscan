package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 107 — SPDX license catalog entry. */
@Entity
@Table(name = "spdx_licenses")
public class SpdxLicenseEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    private UUID listId;
    @Column(nullable = false, length = 128)
    private String remoteId;
    @Column(nullable = false, length = 128)
    private String licenseId;
    @Column(nullable = false, length = 255)
    private String name;
    @Column(length = 512)
    private String reference;
    @Column(nullable = false)
    private boolean osiApproved;
    @Column(nullable = false)
    private boolean fsfLibre;
    @Column(nullable = false)
    private boolean deprecated;
    @Column(length = 64)
    private String categoryCue;
    @Column(nullable = false, length = 32)
    private String source = "SEED";
    @Column(length = 8192)
    private String rawJson;
    private Instant syncedAt;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public UUID getListId() { return listId; }
    public void setListId(UUID listId) { this.listId = listId; }
    public String getRemoteId() { return remoteId; }
    public void setRemoteId(String remoteId) { this.remoteId = remoteId; }
    public String getLicenseId() { return licenseId; }
    public void setLicenseId(String licenseId) { this.licenseId = licenseId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getReference() { return reference; }
    public void setReference(String reference) { this.reference = reference; }
    public boolean isOsiApproved() { return osiApproved; }
    public void setOsiApproved(boolean osiApproved) { this.osiApproved = osiApproved; }
    public boolean isFsfLibre() { return fsfLibre; }
    public void setFsfLibre(boolean fsfLibre) { this.fsfLibre = fsfLibre; }
    public boolean isDeprecated() { return deprecated; }
    public void setDeprecated(boolean deprecated) { this.deprecated = deprecated; }
    public String getCategoryCue() { return categoryCue; }
    public void setCategoryCue(String categoryCue) { this.categoryCue = categoryCue; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public String getRawJson() { return rawJson; }
    public void setRawJson(String rawJson) { this.rawJson = rawJson; }
    public Instant getSyncedAt() { return syncedAt; }
    public void setSyncedAt(Instant syncedAt) { this.syncedAt = syncedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
