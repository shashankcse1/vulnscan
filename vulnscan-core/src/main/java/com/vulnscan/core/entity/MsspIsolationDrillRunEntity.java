package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 212 — persisted MSSP hard-tenancy isolation drill result. */
@Entity
@Table(name = "mssp_isolation_drill_runs")
public class MsspIsolationDrillRunEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false)
    private boolean pass;
    @Column(nullable = false)
    private int checksTotal;
    @Column(nullable = false)
    private int checksPassed;
    @Column(length = 8192)
    private String detailJson;
    @Column(length = 255)
    private String actor;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public boolean isPass() { return pass; }
    public void setPass(boolean pass) { this.pass = pass; }
    public int getChecksTotal() { return checksTotal; }
    public void setChecksTotal(int checksTotal) { this.checksTotal = checksTotal; }
    public int getChecksPassed() { return checksPassed; }
    public void setChecksPassed(int checksPassed) { this.checksPassed = checksPassed; }
    public String getDetailJson() { return detailJson; }
    public void setDetailJson(String detailJson) { this.detailJson = detailJson; }
    public String getActor() { return actor; }
    public void setActor(String actor) { this.actor = actor; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
