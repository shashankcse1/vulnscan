package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 146 — CRA EU Declaration of Conformity (DoC) lite. */
@Entity
@Table(name = "cra_docs")
public class CraDocEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(length = 128)
    private String remoteId;
    @Column(length = 128)
    private String productRemoteId;
    private UUID productId;
    @Column(nullable = false, length = 255)
    private String title;
    @Column(nullable = false, length = 32)
    private String status = "DRAFT";
    @Column(length = 255)
    private String manufacturerName;
    @Column(length = 255)
    private String productName;
    @Column(length = 64)
    private String productVersion;
    @Column(length = 4096)
    private String standardsJson;
    @Column(length = 4096)
    private String essentialRequirementsJson;
    @Column(length = 255)
    private String signatoryName;
    @Column(length = 128)
    private String signatoryRole;
    @Column(length = 255)
    private String place;
    private Instant signedAt;
    @Column(length = 16384)
    private String documentJson;
    @Column(length = 4096)
    private String summaryJson;
    @Column(nullable = false, length = 32)
    private String source = "SEED";
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getRemoteId() { return remoteId; }
    public void setRemoteId(String remoteId) { this.remoteId = remoteId; }
    public String getProductRemoteId() { return productRemoteId; }
    public void setProductRemoteId(String productRemoteId) { this.productRemoteId = productRemoteId; }
    public UUID getProductId() { return productId; }
    public void setProductId(UUID productId) { this.productId = productId; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getManufacturerName() { return manufacturerName; }
    public void setManufacturerName(String manufacturerName) { this.manufacturerName = manufacturerName; }
    public String getProductName() { return productName; }
    public void setProductName(String productName) { this.productName = productName; }
    public String getProductVersion() { return productVersion; }
    public void setProductVersion(String productVersion) { this.productVersion = productVersion; }
    public String getStandardsJson() { return standardsJson; }
    public void setStandardsJson(String standardsJson) { this.standardsJson = standardsJson; }
    public String getEssentialRequirementsJson() { return essentialRequirementsJson; }
    public void setEssentialRequirementsJson(String essentialRequirementsJson) {
        this.essentialRequirementsJson = essentialRequirementsJson;
    }
    public String getSignatoryName() { return signatoryName; }
    public void setSignatoryName(String signatoryName) { this.signatoryName = signatoryName; }
    public String getSignatoryRole() { return signatoryRole; }
    public void setSignatoryRole(String signatoryRole) { this.signatoryRole = signatoryRole; }
    public String getPlace() { return place; }
    public void setPlace(String place) { this.place = place; }
    public Instant getSignedAt() { return signedAt; }
    public void setSignedAt(Instant signedAt) { this.signedAt = signedAt; }
    public String getDocumentJson() { return documentJson; }
    public void setDocumentJson(String documentJson) { this.documentJson = documentJson; }
    public String getSummaryJson() { return summaryJson; }
    public void setSummaryJson(String summaryJson) { this.summaryJson = summaryJson; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
