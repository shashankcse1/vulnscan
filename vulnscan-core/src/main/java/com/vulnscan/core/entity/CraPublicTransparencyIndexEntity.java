package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 156 — CRA public DoC + SBOM combined transparency index row. */
@Entity
@Table(name = "cra_public_transparency_index")
public class CraPublicTransparencyIndexEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String productRemoteId;
    @Column(length = 255)
    private String productName;
    @Column(length = 64)
    private String productVersion;
    @Column(nullable = false, length = 32)
    private String productStatus = "ACTIVE";
    @Column(nullable = false)
    private boolean sbomPublished = false;
    @Column(nullable = false)
    private boolean docPublished = false;
    @Column(nullable = false)
    private int dossierExcerptCount = 0;
    @Column(nullable = false)
    private int transparencyScore = 0;
    @Column(nullable = false, length = 32)
    private String source = "SYNC";
    @Column(nullable = false)
    private Instant indexedAt = Instant.now();
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getProductRemoteId() { return productRemoteId; }
    public void setProductRemoteId(String productRemoteId) { this.productRemoteId = productRemoteId; }
    public String getProductName() { return productName; }
    public void setProductName(String productName) { this.productName = productName; }
    public String getProductVersion() { return productVersion; }
    public void setProductVersion(String productVersion) { this.productVersion = productVersion; }
    public String getProductStatus() { return productStatus; }
    public void setProductStatus(String productStatus) { this.productStatus = productStatus; }
    public boolean isSbomPublished() { return sbomPublished; }
    public void setSbomPublished(boolean sbomPublished) { this.sbomPublished = sbomPublished; }
    public boolean isDocPublished() { return docPublished; }
    public void setDocPublished(boolean docPublished) { this.docPublished = docPublished; }
    public int getDossierExcerptCount() { return dossierExcerptCount; }
    public void setDossierExcerptCount(int dossierExcerptCount) { this.dossierExcerptCount = dossierExcerptCount; }
    public int getTransparencyScore() { return transparencyScore; }
    public void setTransparencyScore(int transparencyScore) { this.transparencyScore = transparencyScore; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getIndexedAt() { return indexedAt; }
    public void setIndexedAt(Instant indexedAt) { this.indexedAt = indexedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
