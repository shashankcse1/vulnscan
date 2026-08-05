package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 67 — Semgrep project ruleset (configs / optional inline YAML). */
@Entity
@Table(name = "semgrep_rulesets")
public class SemgrepRulesetEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String name;
    @Column(length = 512)
    private String description;
    @Column(nullable = false, length = 32)
    private String kind = "SEMGREP";
    @Column(nullable = false, length = 2048)
    private String configsJson = "[]";
    @Column(length = 16384)
    private String inlineYaml;
    @Column(length = 512)
    private String languagesJson;
    @Column(nullable = false)
    private boolean bundled = false;
    @Column(nullable = false)
    private boolean enabled = true;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;
    @Column(length = 255)
    private String createdBy;
    /** Wave 86 — Semgrep App remote policy id when pulled. */
    @Column(length = 128)
    private String externalId;
    /** Wave 86 — MANUAL | BUNDLED | SEMGREP_APP | SEED */
    @Column(length = 32)
    private String source;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public String getKind() { return kind; }
    public void setKind(String kind) { this.kind = kind; }
    public String getConfigsJson() { return configsJson; }
    public void setConfigsJson(String configsJson) { this.configsJson = configsJson; }
    public String getInlineYaml() { return inlineYaml; }
    public void setInlineYaml(String inlineYaml) { this.inlineYaml = inlineYaml; }
    public String getLanguagesJson() { return languagesJson; }
    public void setLanguagesJson(String languagesJson) { this.languagesJson = languagesJson; }
    public boolean isBundled() { return bundled; }
    public void setBundled(boolean bundled) { this.bundled = bundled; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
    public String getCreatedBy() { return createdBy; }
    public void setCreatedBy(String createdBy) { this.createdBy = createdBy; }
    public String getExternalId() { return externalId; }
    public void setExternalId(String externalId) { this.externalId = externalId; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
}
