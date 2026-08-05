package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 181 — EU article traceability registry: versioned CRA/NIS2/DORA article row. */
@Entity
@Table(name = "eu_articles")
public class EuArticleEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 64)
    private String code;
    /** CRA | NIS2 | DORA */
    @Column(nullable = false, length = 16)
    private String framework;
    @Column(nullable = false, length = 255)
    private String title;
    @Column(nullable = false, length = 32)
    private String articleRef;
    @Column(nullable = false, length = 16)
    private String version = "v1";
    @Column(nullable = false, length = 16)
    private String status = "ACTIVE";
    @Column(length = 2048)
    private String detail;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    @Column(nullable = false)
    private Instant updatedAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getCode() { return code; }
    public void setCode(String code) { this.code = code; }
    public String getFramework() { return framework; }
    public void setFramework(String framework) { this.framework = framework; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getArticleRef() { return articleRef; }
    public void setArticleRef(String articleRef) { this.articleRef = articleRef; }
    public String getVersion() { return version; }
    public void setVersion(String version) { this.version = version; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getDetail() { return detail; }
    public void setDetail(String detail) { this.detail = detail; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
