package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 105 — local EPSS/KEV cache row (ThreatIntelService consults this). */
@Entity
@Table(name = "threat_intel_cache")
public class ThreatIntelCacheEntity {
    @Id
    private UUID id;
    @Column(nullable = false, length = 64)
    private String cveId;
    @Column(nullable = false)
    private boolean kev;
    private Double epss;
    private Double percentile;
    @Column(length = 255)
    private String vendorProject;
    @Column(length = 255)
    private String product;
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
    public String getCveId() { return cveId; }
    public void setCveId(String cveId) { this.cveId = cveId; }
    public boolean isKev() { return kev; }
    public void setKev(boolean kev) { this.kev = kev; }
    public Double getEpss() { return epss; }
    public void setEpss(Double epss) { this.epss = epss; }
    public Double getPercentile() { return percentile; }
    public void setPercentile(Double percentile) { this.percentile = percentile; }
    public String getVendorProject() { return vendorProject; }
    public void setVendorProject(String vendorProject) { this.vendorProject = vendorProject; }
    public String getProduct() { return product; }
    public void setProduct(String product) { this.product = product; }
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
