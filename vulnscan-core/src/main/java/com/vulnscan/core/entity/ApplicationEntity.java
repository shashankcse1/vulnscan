package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "applications")
public class ApplicationEntity {
    @Id
    private UUID id;
    @Column(nullable = false, unique = true)
    private String name;
    private String owners;
    @Column(length = 4000)
    private String repositoryIds;
    private int riskScore;
    private Instant createdAt = Instant.now();
    /** Wave 30 — soft tenant scope for portfolio. */
    private UUID tenantId;
    /** Wave 30 — 1=highest … 5=lowest (Dependency-Track / business criticality). */
    private Integer criticality = 3;
    @Column(length = 512)
    private String tags;
    /** Wave 32 — Dependency-Track project version lite. */
    @Column(length = 128)
    private String version;
    /** Wave 84 — DefectDojo Product Type parent. */
    private UUID productTypeId;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getOwners() { return owners; }
    public void setOwners(String owners) { this.owners = owners; }
    public String getRepositoryIds() { return repositoryIds; }
    public void setRepositoryIds(String repositoryIds) { this.repositoryIds = repositoryIds; }
    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public Integer getCriticality() { return criticality; }
    public void setCriticality(Integer criticality) { this.criticality = criticality; }
    public String getTags() { return tags; }
    public void setTags(String tags) { this.tags = tags; }
    public String getVersion() { return version; }
    public void setVersion(String version) { this.version = version; }
    public UUID getProductTypeId() { return productTypeId; }
    public void setProductTypeId(UUID productTypeId) { this.productTypeId = productTypeId; }
}
