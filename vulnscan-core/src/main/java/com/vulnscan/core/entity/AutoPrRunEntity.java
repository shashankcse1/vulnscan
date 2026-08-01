package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 60 — persisted auto-PR tick / run. */
@Entity
@Table(name = "auto_pr_runs")
public class AutoPrRunEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    private UUID configId;
    @Column(nullable = false, length = 32)
    private String status;
    private int planned;
    private int repoCount;
    private int groupCount;
    @Column(length = 8192)
    private String plannedByRepoJson;
    @Column(length = 2048)
    private String error;
    @Column(length = 255)
    private String actor;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public UUID getConfigId() { return configId; }
    public void setConfigId(UUID configId) { this.configId = configId; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public int getPlanned() { return planned; }
    public void setPlanned(int planned) { this.planned = planned; }
    public int getRepoCount() { return repoCount; }
    public void setRepoCount(int repoCount) { this.repoCount = repoCount; }
    public int getGroupCount() { return groupCount; }
    public void setGroupCount(int groupCount) { this.groupCount = groupCount; }
    public String getPlannedByRepoJson() { return plannedByRepoJson; }
    public void setPlannedByRepoJson(String plannedByRepoJson) { this.plannedByRepoJson = plannedByRepoJson; }
    public String getError() { return error; }
    public void setError(String error) { this.error = error; }
    public String getActor() { return actor; }
    public void setActor(String actor) { this.actor = actor; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
