package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 95 — append-only Product Type ACL evaluation audit. */
@Entity
@Table(name = "product_type_acl_evaluations")
public class ProductTypeAclEvaluationEntity {
    @Id
    private UUID id;
    private UUID productTypeId;
    private UUID applicationId;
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
    public UUID getProductTypeId() { return productTypeId; }
    public void setProductTypeId(UUID productTypeId) { this.productTypeId = productTypeId; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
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
