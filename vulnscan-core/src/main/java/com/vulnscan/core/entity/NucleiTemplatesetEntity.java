package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 73 — Nuclei template pack (tags / templates / severity filters). */
@Entity
@Table(name = "nuclei_templatesets")
public class NucleiTemplatesetEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String name;
    @Column(length = 512)
    private String description;
    @Column(length = 2048)
    private String tagsJson;
    @Column(length = 4096)
    private String templatesJson;
    @Column(length = 2048)
    private String excludeTagsJson;
    @Column(length = 256)
    private String severitiesJson;
    @Column(length = 256)
    private String protocolsJson;
    @Column(length = 1024)
    private String templateDir;
    @Column(length = 16384)
    private String inlineYaml;
    private Integer rateLimit;
    private Integer concurrency;
    @Column(nullable = false)
    private boolean bundled = false;
    @Column(nullable = false)
    private boolean enabled = true;
    /** Wave 99 — PD Cloud / remote catalog id when pulled. */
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
    public String getTagsJson() { return tagsJson; }
    public void setTagsJson(String tagsJson) { this.tagsJson = tagsJson; }
    public String getTemplatesJson() { return templatesJson; }
    public void setTemplatesJson(String templatesJson) { this.templatesJson = templatesJson; }
    public String getExcludeTagsJson() { return excludeTagsJson; }
    public void setExcludeTagsJson(String excludeTagsJson) { this.excludeTagsJson = excludeTagsJson; }
    public String getSeveritiesJson() { return severitiesJson; }
    public void setSeveritiesJson(String severitiesJson) { this.severitiesJson = severitiesJson; }
    public String getProtocolsJson() { return protocolsJson; }
    public void setProtocolsJson(String protocolsJson) { this.protocolsJson = protocolsJson; }
    public String getTemplateDir() { return templateDir; }
    public void setTemplateDir(String templateDir) { this.templateDir = templateDir; }
    public String getInlineYaml() { return inlineYaml; }
    public void setInlineYaml(String inlineYaml) { this.inlineYaml = inlineYaml; }
    public Integer getRateLimit() { return rateLimit; }
    public void setRateLimit(Integer rateLimit) { this.rateLimit = rateLimit; }
    public Integer getConcurrency() { return concurrency; }
    public void setConcurrency(Integer concurrency) { this.concurrency = concurrency; }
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
