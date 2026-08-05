package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 83 — Faraday sync run audit row. */
@Entity
@Table(name = "faraday_sync_runs")
public class FaradaySyncRunEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 64)
    private String mode;
    @Column(nullable = false)
    private boolean dryRun = true;
    @Column(nullable = false)
    private int upserted = 0;
    @Column(nullable = false)
    private int exported = 0;
    @Column(nullable = false)
    private int imported = 0;
    @Column(nullable = false)
    private int bound = 0;
    @Column(length = 1024)
    private String error;
    @Column(length = 255)
    private String actor;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getMode() { return mode; }
    public void setMode(String mode) { this.mode = mode; }
    public boolean isDryRun() { return dryRun; }
    public void setDryRun(boolean dryRun) { this.dryRun = dryRun; }
    public int getUpserted() { return upserted; }
    public void setUpserted(int upserted) { this.upserted = upserted; }
    public int getExported() { return exported; }
    public void setExported(int exported) { this.exported = exported; }
    public int getImported() { return imported; }
    public void setImported(int imported) { this.imported = imported; }
    public int getBound() { return bound; }
    public void setBound(int bound) { this.bound = bound; }
    public String getError() { return error; }
    public void setError(String error) { this.error = error; }
    public String getActor() { return actor; }
    public void setActor(String actor) { this.actor = actor; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
