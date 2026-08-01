package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 37 — Dependency-Track-style analysis / quality policy. */
@Entity
@Table(name = "analysis_policies")
public class AnalysisPolicyEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 64)
    private String name = "default";
    @Column(nullable = false)
    private int maxCritical = 0;
    @Column(nullable = false)
    private int maxHigh = -1;
    @Column(nullable = false, length = 16)
    private String failAtOrAbove = "CRITICAL";
    @Column(length = 1024)
    private String forbiddenLicenses;
    /** Wave 39 — optional allow-list (fail unknown licenses when set). */
    @Column(length = 1024)
    private String allowedLicenses;
    private Double blockEpssAbove;
    /** Wave 42 — fail when newest related SBOM age exceeds this (null/-1 = disabled). */
    private Integer maxSbomAgeDays;
    private Instant updatedAt = Instant.now();
    @Column(length = 255)
    private String updatedBy;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public int getMaxCritical() { return maxCritical; }
    public void setMaxCritical(int maxCritical) { this.maxCritical = maxCritical; }
    public int getMaxHigh() { return maxHigh; }
    public void setMaxHigh(int maxHigh) { this.maxHigh = maxHigh; }
    public String getFailAtOrAbove() { return failAtOrAbove; }
    public void setFailAtOrAbove(String failAtOrAbove) { this.failAtOrAbove = failAtOrAbove; }
    public String getForbiddenLicenses() { return forbiddenLicenses; }
    public void setForbiddenLicenses(String forbiddenLicenses) { this.forbiddenLicenses = forbiddenLicenses; }
    public String getAllowedLicenses() { return allowedLicenses; }
    public void setAllowedLicenses(String allowedLicenses) { this.allowedLicenses = allowedLicenses; }
    public Double getBlockEpssAbove() { return blockEpssAbove; }
    public void setBlockEpssAbove(Double blockEpssAbove) { this.blockEpssAbove = blockEpssAbove; }
    public Integer getMaxSbomAgeDays() { return maxSbomAgeDays; }
    public void setMaxSbomAgeDays(Integer maxSbomAgeDays) { this.maxSbomAgeDays = maxSbomAgeDays; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
    public String getUpdatedBy() { return updatedBy; }
    public void setUpdatedBy(String updatedBy) { this.updatedBy = updatedBy; }
}
