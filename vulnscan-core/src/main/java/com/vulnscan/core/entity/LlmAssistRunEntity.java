package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 129 — Local LLM fix-assist run audit row. */
@Entity
@Table(name = "llm_assist_runs")
public class LlmAssistRunEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 64)
    private String mode;
    @Column(nullable = false)
    private boolean dryRun = true;
    @Column(nullable = false, length = 32)
    private String provider;
    @Column(length = 128)
    private String model;
    private UUID findingId;
    @Column(nullable = false)
    private int promptChars;
    @Column(nullable = false)
    private int responseChars;
    @Column(nullable = false)
    private boolean accepted;
    @Column(length = 4096)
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
    public String getProvider() { return provider; }
    public void setProvider(String provider) { this.provider = provider; }
    public String getModel() { return model; }
    public void setModel(String model) { this.model = model; }
    public UUID getFindingId() { return findingId; }
    public void setFindingId(UUID findingId) { this.findingId = findingId; }
    public int getPromptChars() { return promptChars; }
    public void setPromptChars(int promptChars) { this.promptChars = promptChars; }
    public int getResponseChars() { return responseChars; }
    public void setResponseChars(int responseChars) { this.responseChars = responseChars; }
    public boolean isAccepted() { return accepted; }
    public void setAccepted(boolean accepted) { this.accepted = accepted; }
    public String getDetail() { return detail; }
    public void setDetail(String detail) { this.detail = detail; }
    public String getActor() { return actor; }
    public void setActor(String actor) { this.actor = actor; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
