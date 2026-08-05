package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 105 — EPSS / KEV feed entry (CVE row). */
@Entity
@Table(name = "threat_intel_entries")
public class ThreatIntelEntryEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    private UUID feedId;
    @Column(nullable = false, length = 128)
    private String remoteId;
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
    @Column(length = 32)
    private String dueDate;
    @Column(length = 32)
    private String severityCue;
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
    public UUID getFeedId() { return feedId; }
    public void setFeedId(UUID feedId) { this.feedId = feedId; }
    public String getRemoteId() { return remoteId; }
    public void setRemoteId(String remoteId) { this.remoteId = remoteId; }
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
    public String getDueDate() { return dueDate; }
    public void setDueDate(String dueDate) { this.dueDate = dueDate; }
    public String getSeverityCue() { return severityCue; }
    public void setSeverityCue(String severityCue) { this.severityCue = severityCue; }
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
