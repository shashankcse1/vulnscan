package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 100 — ZAP Automation Framework / Hub plan catalog row. */
@Entity
@Table(name = "zap_af_plans")
public class ZapAfPlanEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String remoteId;
    @Column(nullable = false, length = 255)
    private String name;
    @Column(length = 255)
    private String slug;
    @Column(length = 1024)
    private String description;
    @Column(nullable = false, length = 32)
    private String planKind = "AF_YAML";
    @Column(length = 32)
    private String scanMode;
    @Column(nullable = false)
    private boolean ajaxSpider = false;
    @Column(length = 16)
    private String alertThreshold;
    @Column(length = 16384)
    private String planYaml;
    private UUID applicationId;
    private UUID localPolicyId;
    @Column(nullable = false, length = 32)
    private String source = "SEED";
    @Column(length = 8192)
    private String rawJson;
    private Instant syncedAt;
    private Instant lastPulledAt;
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
    public String getSlug() { return slug; }
    public void setSlug(String slug) { this.slug = slug; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public String getPlanKind() { return planKind; }
    public void setPlanKind(String planKind) { this.planKind = planKind; }
    public String getScanMode() { return scanMode; }
    public void setScanMode(String scanMode) { this.scanMode = scanMode; }
    public boolean isAjaxSpider() { return ajaxSpider; }
    public void setAjaxSpider(boolean ajaxSpider) { this.ajaxSpider = ajaxSpider; }
    public String getAlertThreshold() { return alertThreshold; }
    public void setAlertThreshold(String alertThreshold) { this.alertThreshold = alertThreshold; }
    public String getPlanYaml() { return planYaml; }
    public void setPlanYaml(String planYaml) { this.planYaml = planYaml; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
    public UUID getLocalPolicyId() { return localPolicyId; }
    public void setLocalPolicyId(UUID localPolicyId) { this.localPolicyId = localPolicyId; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public String getRawJson() { return rawJson; }
    public void setRawJson(String rawJson) { this.rawJson = rawJson; }
    public Instant getSyncedAt() { return syncedAt; }
    public void setSyncedAt(Instant syncedAt) { this.syncedAt = syncedAt; }
    public Instant getLastPulledAt() { return lastPulledAt; }
    public void setLastPulledAt(Instant lastPulledAt) { this.lastPulledAt = lastPulledAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
