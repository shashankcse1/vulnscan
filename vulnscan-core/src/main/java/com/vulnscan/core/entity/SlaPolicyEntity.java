package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 40 — tenant override for finding SLA defaults/accelerators (JSON). */
@Entity
@Table(name = "sla_policies")
public class SlaPolicyEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, columnDefinition = "TEXT")
    private String defaultsJson;
    @Column(columnDefinition = "TEXT")
    private String acceleratorsJson;
    private Instant updatedAt = Instant.now();
    @Column(length = 255)
    private String updatedBy;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getDefaultsJson() { return defaultsJson; }
    public void setDefaultsJson(String defaultsJson) { this.defaultsJson = defaultsJson; }
    public String getAcceleratorsJson() { return acceleratorsJson; }
    public void setAcceleratorsJson(String acceleratorsJson) { this.acceleratorsJson = acceleratorsJson; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
    public String getUpdatedBy() { return updatedBy; }
    public void setUpdatedBy(String updatedBy) { this.updatedBy = updatedBy; }
}
