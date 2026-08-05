package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 213 — reference deployment acceptance run (role gate + path + hash + air-gap + isolation). */
@Entity
@Table(name = "eu_reference_acceptance_runs")
public class EuReferenceAcceptanceRunEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 32)
    private String roleCue;
    @Column(nullable = false)
    private boolean pass;
    @Column(nullable = false)
    private boolean gatePass;
    @Column(nullable = false)
    private double pathCompletionPercent;
    @Column(nullable = false)
    private int hashedBindings;
    @Column(length = 16)
    private String airGapFreshnessStatus;
    @Column(nullable = false)
    private boolean isolationPass;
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
    public String getRoleCue() { return roleCue; }
    public void setRoleCue(String roleCue) { this.roleCue = roleCue; }
    public boolean isPass() { return pass; }
    public void setPass(boolean pass) { this.pass = pass; }
    public boolean isGatePass() { return gatePass; }
    public void setGatePass(boolean gatePass) { this.gatePass = gatePass; }
    public double getPathCompletionPercent() { return pathCompletionPercent; }
    public void setPathCompletionPercent(double pathCompletionPercent) { this.pathCompletionPercent = pathCompletionPercent; }
    public int getHashedBindings() { return hashedBindings; }
    public void setHashedBindings(int hashedBindings) { this.hashedBindings = hashedBindings; }
    public String getAirGapFreshnessStatus() { return airGapFreshnessStatus; }
    public void setAirGapFreshnessStatus(String airGapFreshnessStatus) { this.airGapFreshnessStatus = airGapFreshnessStatus; }
    public boolean isIsolationPass() { return isolationPass; }
    public void setIsolationPass(boolean isolationPass) { this.isolationPass = isolationPass; }
    public String getDetailJson() { return detailJson; }
    public void setDetailJson(String detailJson) { this.detailJson = detailJson; }
    public String getActor() { return actor; }
    public void setActor(String actor) { this.actor = actor; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
