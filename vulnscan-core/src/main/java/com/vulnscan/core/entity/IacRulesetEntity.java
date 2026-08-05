package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 71 — Trivy/Checkov IaC ruleset (frameworks / checks / policy paths). */
@Entity
@Table(name = "iac_rulesets")
public class IacRulesetEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String name;
    @Column(length = 512)
    private String description;
    @Column(nullable = false, length = 32)
    private String engine = "BOTH";
    @Column(length = 1024)
    private String frameworksJson;
    @Column(length = 4096)
    private String checksJson;
    @Column(length = 4096)
    private String skipChecksJson;
    @Column(length = 32)
    private String severity;
    @Column(length = 2048)
    private String policyPathsJson;
    @Column(length = 16384)
    private String inlinePolicy;
    @Column(nullable = false)
    private boolean softFail = false;
    @Column(nullable = false)
    private boolean bundled = false;
    @Column(nullable = false)
    private boolean enabled = true;
    /** Wave 101 — Bridgecrew / Checkov Cloud remote catalog id when pulled. */
    @Column(length = 128)
    private String externalId;
    @Column(nullable = false, length = 32)
    private String source = "LOCAL";
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;
    @Column(length = 255)
    private String createdBy;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public String getEngine() { return engine; }
    public void setEngine(String engine) { this.engine = engine; }
    public String getFrameworksJson() { return frameworksJson; }
    public void setFrameworksJson(String frameworksJson) { this.frameworksJson = frameworksJson; }
    public String getChecksJson() { return checksJson; }
    public void setChecksJson(String checksJson) { this.checksJson = checksJson; }
    public String getSkipChecksJson() { return skipChecksJson; }
    public void setSkipChecksJson(String skipChecksJson) { this.skipChecksJson = skipChecksJson; }
    public String getSeverity() { return severity; }
    public void setSeverity(String severity) { this.severity = severity; }
    public String getPolicyPathsJson() { return policyPathsJson; }
    public void setPolicyPathsJson(String policyPathsJson) { this.policyPathsJson = policyPathsJson; }
    public String getInlinePolicy() { return inlinePolicy; }
    public void setInlinePolicy(String inlinePolicy) { this.inlinePolicy = inlinePolicy; }
    public boolean isSoftFail() { return softFail; }
    public void setSoftFail(boolean softFail) { this.softFail = softFail; }
    public boolean isBundled() { return bundled; }
    public void setBundled(boolean bundled) { this.bundled = bundled; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public String getExternalId() { return externalId; }
    public void setExternalId(String externalId) { this.externalId = externalId; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
    public String getCreatedBy() { return createdBy; }
    public void setCreatedBy(String createdBy) { this.createdBy = createdBy; }
}
