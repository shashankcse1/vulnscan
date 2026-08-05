package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 153 — EUVD advisory cache hit linked to an open finding. */
@Entity
@Table(name = "euvd_finding_enrichments")
public class EuvdFindingEnrichmentEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false)
    private UUID findingId;
    @Column(nullable = false, length = 128)
    private String cve;
    @Column(length = 128)
    private String euvdId;
    @Column(length = 512)
    private String advisoryTitle;
    @Column(length = 32)
    private String severityCue;
    @Column(nullable = false, length = 16)
    private String status = "MISS";
    @Column(length = 4096)
    private String detailJson;
    private Instant enrichedAt;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public UUID getFindingId() { return findingId; }
    public void setFindingId(UUID findingId) { this.findingId = findingId; }
    public String getCve() { return cve; }
    public void setCve(String cve) { this.cve = cve; }
    public String getEuvdId() { return euvdId; }
    public void setEuvdId(String euvdId) { this.euvdId = euvdId; }
    public String getAdvisoryTitle() { return advisoryTitle; }
    public void setAdvisoryTitle(String advisoryTitle) { this.advisoryTitle = advisoryTitle; }
    public String getSeverityCue() { return severityCue; }
    public void setSeverityCue(String severityCue) { this.severityCue = severityCue; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getDetailJson() { return detailJson; }
    public void setDetailJson(String detailJson) { this.detailJson = detailJson; }
    public Instant getEnrichedAt() { return enrichedAt; }
    public void setEnrichedAt(Instant enrichedAt) { this.enrichedAt = enrichedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
