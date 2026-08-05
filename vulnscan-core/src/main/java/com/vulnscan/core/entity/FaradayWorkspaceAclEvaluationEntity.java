package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 97 — append-only Faraday workspace ACL evaluation audit. */
@Entity
@Table(name = "faraday_workspace_acl_evaluations")
public class FaradayWorkspaceAclEvaluationEntity {
    @Id
    private UUID id;
    private UUID workspaceId;
    @Column(nullable = false, length = 255)
    private String subject;
    @Column(nullable = false, length = 64)
    private String action;
    @Column(nullable = false, length = 16)
    private String decision;
    @Column(length = 32)
    private String matchedRole;
    @Column(length = 1024)
    private String detail;
    @Column(length = 255)
    private String actor;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getWorkspaceId() { return workspaceId; }
    public void setWorkspaceId(UUID workspaceId) { this.workspaceId = workspaceId; }
    public String getSubject() { return subject; }
    public void setSubject(String subject) { this.subject = subject; }
    public String getAction() { return action; }
    public void setAction(String action) { this.action = action; }
    public String getDecision() { return decision; }
    public void setDecision(String decision) { this.decision = decision; }
    public String getMatchedRole() { return matchedRole; }
    public void setMatchedRole(String matchedRole) { this.matchedRole = matchedRole; }
    public String getDetail() { return detail; }
    public void setDetail(String detail) { this.detail = detail; }
    public String getActor() { return actor; }
    public void setActor(String actor) { this.actor = actor; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
