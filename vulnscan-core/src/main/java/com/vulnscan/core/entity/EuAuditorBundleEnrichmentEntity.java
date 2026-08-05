package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 179 — EU auditor bundle SLA/trend enrichment attachment. */
@Entity
@Table(name = "eu_auditor_bundle_enrichments")
public class EuAuditorBundleEnrichmentEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false)
    private UUID bundleId;
    @Column(nullable = false, length = 16)
    private String status = "ENRICHED";
    @Column(length = 16384)
    private String enrichmentJson;
    @Column(length = 2048)
    private String detail;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public UUID getBundleId() { return bundleId; }
    public void setBundleId(UUID bundleId) { this.bundleId = bundleId; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getEnrichmentJson() { return enrichmentJson; }
    public void setEnrichmentJson(String enrichmentJson) { this.enrichmentJson = enrichmentJson; }
    public String getDetail() { return detail; }
    public void setDetail(String detail) { this.detail = detail; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
