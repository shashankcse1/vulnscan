package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 220 — evaluator share pack run (acceptance + export + counsel excerpt). */
@Entity
@Table(name = "eu_evaluator_share_runs")
public class EuEvaluatorShareRunEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 32)
    private String roleCue;
    @Column(nullable = false)
    private boolean pass;
    @Column(nullable = false)
    private boolean acceptancePass;
    @Column(length = 16384)
    private String detailJson;
    @Column(length = 255)
    private String actor;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getRoleCue() { return roleCue; }
    public void setRoleCue(String roleCue) { this.roleCue = roleCue; }
    public boolean isPass() { return pass; }
    public void setPass(boolean pass) { this.pass = pass; }
    public boolean isAcceptancePass() { return acceptancePass; }
    public void setAcceptancePass(boolean acceptancePass) { this.acceptancePass = acceptancePass; }
    public String getDetailJson() { return detailJson; }
    public void setDetailJson(String detailJson) { this.detailJson = detailJson; }
    public String getActor() { return actor; }
    public void setActor(String actor) { this.actor = actor; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
