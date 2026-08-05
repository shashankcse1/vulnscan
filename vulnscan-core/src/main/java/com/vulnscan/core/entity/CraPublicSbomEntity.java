package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 143 — CRA Art.20 public product SBOM row (CycloneDX/SPDX-ish lite). */
@Entity
@Table(name = "cra_public_sboms")
public class CraPublicSbomEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String productRemoteId;
    @Column(nullable = false, length = 32)
    private String format;
    @Column(length = 64)
    private String version;
    @Column(nullable = false)
    private int componentCount;
    @Column(length = 64)
    private String publicToken;
    @Column(nullable = false)
    private boolean published;
    @Column(length = 16384)
    private String documentJson;
    @Column(nullable = false, length = 32)
    private String source = "SEED";
    private Instant publishedAt;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getProductRemoteId() { return productRemoteId; }
    public void setProductRemoteId(String productRemoteId) { this.productRemoteId = productRemoteId; }
    public String getFormat() { return format; }
    public void setFormat(String format) { this.format = format; }
    public String getVersion() { return version; }
    public void setVersion(String version) { this.version = version; }
    public int getComponentCount() { return componentCount; }
    public void setComponentCount(int componentCount) { this.componentCount = componentCount; }
    public String getPublicToken() { return publicToken; }
    public void setPublicToken(String publicToken) { this.publicToken = publicToken; }
    public boolean isPublished() { return published; }
    public void setPublished(boolean published) { this.published = published; }
    public String getDocumentJson() { return documentJson; }
    public void setDocumentJson(String documentJson) { this.documentJson = documentJson; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getPublishedAt() { return publishedAt; }
    public void setPublishedAt(Instant publishedAt) { this.publishedAt = publishedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
