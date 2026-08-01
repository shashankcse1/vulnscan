package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 77 — package / license / application node in attribution graph. */
@Entity
@Table(name = "license_graph_nodes")
public class LicenseGraphNodeEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 512)
    private String nodeKey;
    @Column(nullable = false, length = 32)
    private String nodeType;
    @Column(nullable = false, length = 255)
    private String name;
    @Column(length = 128)
    private String version;
    @Column(length = 512)
    private String purl;
    @Column(length = 2048)
    private String licenseIdsJson;
    @Column(length = 32)
    private String complianceStatus;
    private UUID sbomId;
    private UUID applicationId;
    @Column(length = 255)
    private String packageName;
    @Column(nullable = false, length = 32)
    private String source = "SEED";
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getNodeKey() { return nodeKey; }
    public void setNodeKey(String nodeKey) { this.nodeKey = nodeKey; }
    public String getNodeType() { return nodeType; }
    public void setNodeType(String nodeType) { this.nodeType = nodeType; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getVersion() { return version; }
    public void setVersion(String version) { this.version = version; }
    public String getPurl() { return purl; }
    public void setPurl(String purl) { this.purl = purl; }
    public String getLicenseIdsJson() { return licenseIdsJson; }
    public void setLicenseIdsJson(String licenseIdsJson) { this.licenseIdsJson = licenseIdsJson; }
    public String getComplianceStatus() { return complianceStatus; }
    public void setComplianceStatus(String complianceStatus) { this.complianceStatus = complianceStatus; }
    public UUID getSbomId() { return sbomId; }
    public void setSbomId(UUID sbomId) { this.sbomId = sbomId; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
    public String getPackageName() { return packageName; }
    public void setPackageName(String packageName) { this.packageName = packageName; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
