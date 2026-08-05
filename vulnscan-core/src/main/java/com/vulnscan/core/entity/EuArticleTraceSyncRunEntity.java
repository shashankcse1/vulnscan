package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 181 — EU article traceability seed/evaluate sync run. */
@Entity
@Table(name = "eu_article_trace_sync_runs")
public class EuArticleTraceSyncRunEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 64)
    private String mode;
    @Column(nullable = false)
    private boolean dryRun = true;
    @Column(nullable = false)
    private int articlesSeeded = 0;
    @Column(nullable = false)
    private int controlsSeeded = 0;
    @Column(nullable = false)
    private int bindingsEvaluated = 0;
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
    public int getArticlesSeeded() { return articlesSeeded; }
    public void setArticlesSeeded(int articlesSeeded) { this.articlesSeeded = articlesSeeded; }
    public int getControlsSeeded() { return controlsSeeded; }
    public void setControlsSeeded(int controlsSeeded) { this.controlsSeeded = controlsSeeded; }
    public int getBindingsEvaluated() { return bindingsEvaluated; }
    public void setBindingsEvaluated(int bindingsEvaluated) { this.bindingsEvaluated = bindingsEvaluated; }
    public String getDetail() { return detail; }
    public void setDetail(String detail) { this.detail = detail; }
    public String getActor() { return actor; }
    public void setActor(String actor) { this.actor = actor; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
