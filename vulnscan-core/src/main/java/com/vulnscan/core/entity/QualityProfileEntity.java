package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 68 — Sonar-style quality profile (per-language rule activation). */
@Entity
@Table(name = "quality_profiles")
public class QualityProfileEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String name;
    @Column(nullable = false, length = 32)
    private String language;
    @Column(length = 512)
    private String description;
    private UUID parentProfileId;
    @Column(nullable = false)
    private boolean bundled = false;
    @Column(nullable = false)
    private boolean enabled = true;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;
    @Column(length = 255)
    private String createdBy;
    /** Wave 88 — Sonar remote quality profile key when pulled. */
    @Column(length = 128)
    private String externalId;
    /** Wave 88 — MANUAL | BUNDLED | SONAR | SEED */
    @Column(length = 32)
    private String source;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getLanguage() { return language; }
    public void setLanguage(String language) { this.language = language; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public UUID getParentProfileId() { return parentProfileId; }
    public void setParentProfileId(UUID parentProfileId) { this.parentProfileId = parentProfileId; }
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
