package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 90 — OPA gate decision run audit. */
@Entity
@Table(name = "opa_decision_runs")
public class OpaDecisionRunEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    private UUID packId;
    @Column(length = 64)
    private String packName;
    private UUID scanJobId;
    private UUID applicationId;
    @Column(length = 32)
    private String engine;
    @Column(nullable = false)
    private boolean passed;
    @Column(nullable = false)
    private int violationCount = 0;
    @Column(length = 8192)
    private String violationsJson;
    @Column(length = 4096)
    private String inputCueJson;
    @Column(length = 255)
    private String actor;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public UUID getPackId() { return packId; }
    public void setPackId(UUID packId) { this.packId = packId; }
    public String getPackName() { return packName; }
    public void setPackName(String packName) { this.packName = packName; }
    public UUID getScanJobId() { return scanJobId; }
    public void setScanJobId(UUID scanJobId) { this.scanJobId = scanJobId; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
    public String getEngine() { return engine; }
    public void setEngine(String engine) { this.engine = engine; }
    public boolean isPassed() { return passed; }
    public void setPassed(boolean passed) { this.passed = passed; }
    public int getViolationCount() { return violationCount; }
    public void setViolationCount(int violationCount) { this.violationCount = violationCount; }
    public String getViolationsJson() { return violationsJson; }
    public void setViolationsJson(String violationsJson) { this.violationsJson = violationsJson; }
    public String getInputCueJson() { return inputCueJson; }
    public void setInputCueJson(String inputCueJson) { this.inputCueJson = inputCueJson; }
    public String getActor() { return actor; }
    public void setActor(String actor) { this.actor = actor; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
