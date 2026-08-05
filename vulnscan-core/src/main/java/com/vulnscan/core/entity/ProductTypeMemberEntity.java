package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 95 — DefectDojo Product Type members / ACL lite. */
@Entity
@Table(name = "product_type_members")
public class ProductTypeMemberEntity {
    @Id
    private UUID id;
    @Column(nullable = false)
    private UUID productTypeId;
    @Column(nullable = false, length = 255)
    private String subject;
    @Column(nullable = false, length = 32)
    private String role = "VIEWER";
    @Column(nullable = false, length = 32)
    private String source = "MANUAL";
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    @Column(length = 255)
    private String createdBy;
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getProductTypeId() { return productTypeId; }
    public void setProductTypeId(UUID productTypeId) { this.productTypeId = productTypeId; }
    public String getSubject() { return subject; }
    public void setSubject(String subject) { this.subject = subject; }
    public String getRole() { return role; }
    public void setRole(String role) { this.role = role; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public String getCreatedBy() { return createdBy; }
    public void setCreatedBy(String createdBy) { this.createdBy = createdBy; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
