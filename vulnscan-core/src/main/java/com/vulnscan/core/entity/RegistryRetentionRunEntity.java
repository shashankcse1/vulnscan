package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 85 — Harbor retention execute/preview run audit. */
@Entity
@Table(name = "registry_retention_runs")
public class RegistryRetentionRunEntity {
    @Id
    private UUID id;
    @Column(nullable = false)
    private UUID projectId;
    private UUID policyId;
    @Column(nullable = false)
    private boolean dryRun = true;
    @Column(nullable = false)
    private int candidates = 0;
    @Column(nullable = false)
    private int deleted = 0;
    @Column(nullable = false)
    private int protectedCount = 0;
    @Column(length = 8192)
    private String detailJson;
    @Column(length = 255)
    private String actor;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getProjectId() { return projectId; }
    public void setProjectId(UUID projectId) { this.projectId = projectId; }
    public UUID getPolicyId() { return policyId; }
    public void setPolicyId(UUID policyId) { this.policyId = policyId; }
    public boolean isDryRun() { return dryRun; }
    public void setDryRun(boolean dryRun) { this.dryRun = dryRun; }
    public int getCandidates() { return candidates; }
    public void setCandidates(int candidates) { this.candidates = candidates; }
    public int getDeleted() { return deleted; }
    public void setDeleted(int deleted) { this.deleted = deleted; }
    public int getProtectedCount() { return protectedCount; }
    public void setProtectedCount(int protectedCount) { this.protectedCount = protectedCount; }
    public String getDetailJson() { return detailJson; }
    public void setDetailJson(String detailJson) { this.detailJson = detailJson; }
    public String getActor() { return actor; }
    public void setActor(String actor) { this.actor = actor; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
