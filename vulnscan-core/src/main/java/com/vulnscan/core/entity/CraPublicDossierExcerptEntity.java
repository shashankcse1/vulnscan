package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 149 — CRA public Annex VII dossier section excerpt (redacted cues only). */
@Entity
@Table(name = "cra_public_dossier_excerpts")
public class CraPublicDossierExcerptEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String productRemoteId;
    @Column(length = 128)
    private String dossierRemoteId;
    @Column(nullable = false, length = 32)
    private String sectionCode;
    @Column(nullable = false, length = 255)
    private String title;
    @Column(nullable = false, length = 32)
    private String status = "MISSING";
    @Column(length = 8192)
    private String excerptJson;
    @Column(nullable = false)
    private boolean published;
    private Instant publishedAt;
    @Column(nullable = false, length = 32)
    private String source = "SEED";
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getProductRemoteId() { return productRemoteId; }
    public void setProductRemoteId(String productRemoteId) { this.productRemoteId = productRemoteId; }
    public String getDossierRemoteId() { return dossierRemoteId; }
    public void setDossierRemoteId(String dossierRemoteId) { this.dossierRemoteId = dossierRemoteId; }
    public String getSectionCode() { return sectionCode; }
    public void setSectionCode(String sectionCode) { this.sectionCode = sectionCode; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getExcerptJson() { return excerptJson; }
    public void setExcerptJson(String excerptJson) { this.excerptJson = excerptJson; }
    public boolean isPublished() { return published; }
    public void setPublished(boolean published) { this.published = published; }
    public Instant getPublishedAt() { return publishedAt; }
    public void setPublishedAt(Instant publishedAt) { this.publishedAt = publishedAt; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
