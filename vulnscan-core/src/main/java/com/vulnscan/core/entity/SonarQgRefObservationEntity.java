package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 94 — Sonar QG branch/PR status observation. */
@Entity
@Table(name = "sonar_qg_ref_observations")
public class SonarQgRefObservationEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    private UUID bindingId;
    private UUID catalogId;
    private UUID applicationId;
    @Column(length = 255)
    private String sonarProjectKey;
    @Column(nullable = false, length = 32)
    private String refType;
    @Column(nullable = false, length = 255)
    private String refName;
    @Column(nullable = false, length = 32)
    private String status;
    @Column(length = 8192)
    private String conditionsJson;
    @Column(length = 255)
    private String analysisCue;
    @Column(nullable = false, length = 32)
    private String source = "SEED";
    @Column(length = 255)
    private String actor;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public UUID getBindingId() { return bindingId; }
    public void setBindingId(UUID bindingId) { this.bindingId = bindingId; }
    public UUID getCatalogId() { return catalogId; }
    public void setCatalogId(UUID catalogId) { this.catalogId = catalogId; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
    public String getSonarProjectKey() { return sonarProjectKey; }
    public void setSonarProjectKey(String sonarProjectKey) { this.sonarProjectKey = sonarProjectKey; }
    public String getRefType() { return refType; }
    public void setRefType(String refType) { this.refType = refType; }
    public String getRefName() { return refName; }
    public void setRefName(String refName) { this.refName = refName; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getConditionsJson() { return conditionsJson; }
    public void setConditionsJson(String conditionsJson) { this.conditionsJson = conditionsJson; }
    public String getAnalysisCue() { return analysisCue; }
    public void setAnalysisCue(String analysisCue) { this.analysisCue = analysisCue; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public String getActor() { return actor; }
    public void setActor(String actor) { this.actor = actor; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
