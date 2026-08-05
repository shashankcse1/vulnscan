package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 172 — CRA public portal meta sync run audit row. */
@Entity
@Table(name = "cra_public_portal_sync_runs")
public class CraPublicPortalSyncRunEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 64)
    private String mode;
    @Column(nullable = false)
    private boolean dryRun = true;
    @Column(nullable = false)
    private int products = 0;
    @Column(nullable = false)
    private int publishedSboms = 0;
    @Column(nullable = false)
    private int publishedDocs = 0;
    @Column(nullable = false)
    private int publishedRiskClasses = 0;
    @Column(nullable = false)
    private int publishedAdvisories = 0;
    @Column(nullable = false)
    private int dossierExcerpts = 0;
    @Column(length = 1024)
    private String detail;
    @Column(length = 255)
    private String actor;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getMode() { return mode; }
    public void setMode(String mode) { this.mode = mode; }
    public boolean isDryRun() { return dryRun; }
    public void setDryRun(boolean dryRun) { this.dryRun = dryRun; }
    public int getProducts() { return products; }
    public void setProducts(int products) { this.products = products; }
    public int getPublishedSboms() { return publishedSboms; }
    public void setPublishedSboms(int publishedSboms) { this.publishedSboms = publishedSboms; }
    public int getPublishedDocs() { return publishedDocs; }
    public void setPublishedDocs(int publishedDocs) { this.publishedDocs = publishedDocs; }
    public int getPublishedRiskClasses() { return publishedRiskClasses; }
    public void setPublishedRiskClasses(int publishedRiskClasses) {
        this.publishedRiskClasses = publishedRiskClasses;
    }
    public int getPublishedAdvisories() { return publishedAdvisories; }
    public void setPublishedAdvisories(int publishedAdvisories) {
        this.publishedAdvisories = publishedAdvisories;
    }
    public int getDossierExcerpts() { return dossierExcerpts; }
    public void setDossierExcerpts(int dossierExcerpts) { this.dossierExcerpts = dossierExcerpts; }
    public String getDetail() { return detail; }
    public void setDetail(String detail) { this.detail = detail; }
    public String getActor() { return actor; }
    public void setActor(String actor) { this.actor = actor; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
