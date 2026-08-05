package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 127 — EU CRA / NIS2 product registry row (evidence pack lite). */
@Entity
@Table(name = "cra_products")
public class CraProductEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String remoteId;
    @Column(nullable = false, length = 255)
    private String name;
    @Column(nullable = false, length = 32)
    private String productType;
    @Column(length = 64)
    private String version;
    private UUID applicationId;
    private Instant supportPeriodEnd;
    @Column(length = 255)
    private String manufacturer;
    @Column(nullable = false)
    private boolean ceMarking;
    @Column(nullable = false)
    private boolean sbomRequired = true;
    @Column(nullable = false, length = 32)
    private String status = "DRAFT";
    @Column(nullable = false, length = 32)
    private String source = "SEED";
    @Column(length = 1024)
    private String description;
    @Column(length = 4096)
    private String rawJson;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getRemoteId() { return remoteId; }
    public void setRemoteId(String remoteId) { this.remoteId = remoteId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getProductType() { return productType; }
    public void setProductType(String productType) { this.productType = productType; }
    public String getVersion() { return version; }
    public void setVersion(String version) { this.version = version; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
    public Instant getSupportPeriodEnd() { return supportPeriodEnd; }
    public void setSupportPeriodEnd(Instant supportPeriodEnd) { this.supportPeriodEnd = supportPeriodEnd; }
    public String getManufacturer() { return manufacturer; }
    public void setManufacturer(String manufacturer) { this.manufacturer = manufacturer; }
    public boolean isCeMarking() { return ceMarking; }
    public void setCeMarking(boolean ceMarking) { this.ceMarking = ceMarking; }
    public boolean isSbomRequired() { return sbomRequired; }
    public void setSbomRequired(boolean sbomRequired) { this.sbomRequired = sbomRequired; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public String getRawJson() { return rawJson; }
    public void setRawJson(String rawJson) { this.rawJson = rawJson; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
