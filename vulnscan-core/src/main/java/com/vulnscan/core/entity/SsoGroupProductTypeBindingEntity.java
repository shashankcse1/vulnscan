package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 96 — SSO group → Product Type role binding. */
@Entity
@Table(name = "sso_group_product_type_bindings")
public class SsoGroupProductTypeBindingEntity {
    @Id
    private UUID id;
    @Column(nullable = false)
    private UUID productTypeId;
    @Column(nullable = false)
    private UUID groupCatalogId;
    @Column(nullable = false, length = 32)
    private String role = "VIEWER";
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    @Column(length = 255)
    private String createdBy;
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getProductTypeId() { return productTypeId; }
    public void setProductTypeId(UUID productTypeId) { this.productTypeId = productTypeId; }
    public UUID getGroupCatalogId() { return groupCatalogId; }
    public void setGroupCatalogId(UUID groupCatalogId) { this.groupCatalogId = groupCatalogId; }
    public String getRole() { return role; }
    public void setRole(String role) { this.role = role; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public String getCreatedBy() { return createdBy; }
    public void setCreatedBy(String createdBy) { this.createdBy = createdBy; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
