package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 75 — OWASP ZAP scan policy / context pack. */
@Entity
@Table(name = "zap_policies")
public class ZapPolicyEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String name;
    @Column(length = 512)
    private String description;
    @Column(nullable = false, length = 32)
    private String scanMode = "BASELINE";
    @Column(nullable = false)
    private boolean ajaxSpider = false;
    private Integer maxDurationMin;
    @Column(length = 16)
    private String alertThreshold;
    @Column(length = 16)
    private String strength;
    @Column(length = 2048)
    private String includePathsJson;
    @Column(length = 2048)
    private String excludePathsJson;
    @Column(nullable = false)
    private boolean failOnWarn = false;
    @Column(length = 1024)
    private String configFile;
    @Column(length = 1024)
    private String contextFile;
    @Column(length = 16384)
    private String inlineConfig;
    @Column(length = 1024)
    private String zapOptions;
    @Column(nullable = false)
    private boolean bundled = false;
    @Column(nullable = false)
    private boolean enabled = true;
    /** Wave 100 — ZAP Hub / AF remote catalog id when pulled. */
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
    public String getScanMode() { return scanMode; }
    public void setScanMode(String scanMode) { this.scanMode = scanMode; }
    public boolean isAjaxSpider() { return ajaxSpider; }
    public void setAjaxSpider(boolean ajaxSpider) { this.ajaxSpider = ajaxSpider; }
    public Integer getMaxDurationMin() { return maxDurationMin; }
    public void setMaxDurationMin(Integer maxDurationMin) { this.maxDurationMin = maxDurationMin; }
    public String getAlertThreshold() { return alertThreshold; }
    public void setAlertThreshold(String alertThreshold) { this.alertThreshold = alertThreshold; }
    public String getStrength() { return strength; }
    public void setStrength(String strength) { this.strength = strength; }
    public String getIncludePathsJson() { return includePathsJson; }
    public void setIncludePathsJson(String includePathsJson) { this.includePathsJson = includePathsJson; }
    public String getExcludePathsJson() { return excludePathsJson; }
    public void setExcludePathsJson(String excludePathsJson) { this.excludePathsJson = excludePathsJson; }
    public boolean isFailOnWarn() { return failOnWarn; }
    public void setFailOnWarn(boolean failOnWarn) { this.failOnWarn = failOnWarn; }
    public String getConfigFile() { return configFile; }
    public void setConfigFile(String configFile) { this.configFile = configFile; }
    public String getContextFile() { return contextFile; }
    public void setContextFile(String contextFile) { this.contextFile = contextFile; }
    public String getInlineConfig() { return inlineConfig; }
    public void setInlineConfig(String inlineConfig) { this.inlineConfig = inlineConfig; }
    public String getZapOptions() { return zapOptions; }
    public void setZapOptions(String zapOptions) { this.zapOptions = zapOptions; }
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
