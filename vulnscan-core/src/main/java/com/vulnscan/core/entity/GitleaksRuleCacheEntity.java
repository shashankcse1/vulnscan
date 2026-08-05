package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 110 — local Gitleaks advisory cache. */
@Entity
@Table(name = "gitleaks_rule_cache")
public class GitleaksRuleCacheEntity {
    @Id
    private UUID id;
    @Column(nullable = false, length = 128)
    private String ruleId;
    @Column(length = 255)
    private String pathFilter;
    @Column(length = 64)
    private String tags;
    @Column(length = 32)
    private String severity;
    @Column(length = 128)
    private String entropy;
    @Column(length = 512)
    private String title;
    @Column(length = 64)
    private String configVersion;
    @Column(nullable = false, length = 32)
    private String source = "SEED";
    @Column(nullable = false)
    private Instant fetchedAt = Instant.now();
    @Column(nullable = false)
    private Instant expiresAt;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public String getRuleId() { return ruleId; }
    public void setRuleId(String ruleId) { this.ruleId = ruleId; }
    public String getPathFilter() { return pathFilter; }
    public void setPathFilter(String pathFilter) { this.pathFilter = pathFilter; }
    public String getTags() { return tags; }
    public void setTags(String tags) { this.tags = tags; }
    public String getSeverity() { return severity; }
    public void setSeverity(String severity) { this.severity = severity; }
    public String getEntropy() { return entropy; }
    public void setEntropy(String entropy) { this.entropy = entropy; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getConfigVersion() { return configVersion; }
    public void setConfigVersion(String configVersion) { this.configVersion = configVersion; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getFetchedAt() { return fetchedAt; }
    public void setFetchedAt(Instant fetchedAt) { this.fetchedAt = fetchedAt; }
    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
