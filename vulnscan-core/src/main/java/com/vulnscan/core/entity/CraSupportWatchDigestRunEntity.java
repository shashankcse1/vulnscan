package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 157 — CRA support-watch digest deepen run audit row. */
@Entity
@Table(name = "cra_support_watch_digest_runs")
public class CraSupportWatchDigestRunEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 64)
    private String mode;
    @Column(nullable = false)
    private boolean dryRun = true;
    @Column(nullable = false)
    private int openWatches = 0;
    @Column(nullable = false)
    private int watchesEvaluated = 0;
    @Column(nullable = false)
    private int digestSent = 0;
    @Column(length = 32)
    private String scheduleKind;
    @Column(length = 1024)
    private String detail;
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
    public int getOpenWatches() { return openWatches; }
    public void setOpenWatches(int openWatches) { this.openWatches = openWatches; }
    public int getWatchesEvaluated() { return watchesEvaluated; }
    public void setWatchesEvaluated(int watchesEvaluated) { this.watchesEvaluated = watchesEvaluated; }
    public int getDigestSent() { return digestSent; }
    public void setDigestSent(int digestSent) { this.digestSent = digestSent; }
    public String getScheduleKind() { return scheduleKind; }
    public void setScheduleKind(String scheduleKind) { this.scheduleKind = scheduleKind; }
    public String getDetail() { return detail; }
    public void setDetail(String detail) { this.detail = detail; }
    public String getActor() { return actor; }
    public void setActor(String actor) { this.actor = actor; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
