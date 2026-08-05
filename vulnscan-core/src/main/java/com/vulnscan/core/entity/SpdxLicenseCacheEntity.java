package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 107 — local SPDX license cache (LicenseComplianceOpsService consults this). */
@Entity
@Table(name = "spdx_license_cache")
public class SpdxLicenseCacheEntity {
    @Id
    private UUID id;
    @Column(nullable = false, length = 128)
    private String licenseId;
    @Column(length = 255)
    private String name;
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
    @Column(nullable = false)
    private Instant fetchedAt = Instant.now();
    @Column(nullable = false)
    private Instant expiresAt;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public String getLicenseId() { return licenseId; }
    public void setLicenseId(String licenseId) { this.licenseId = licenseId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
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
    public Instant getFetchedAt() { return fetchedAt; }
    public void setFetchedAt(Instant fetchedAt) { this.fetchedAt = fetchedAt; }
    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
