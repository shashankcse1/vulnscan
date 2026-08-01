package com.vulnscan.core.entity;

import com.vulnscan.core.domain.Role;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.util.UUID;

@Entity
@Table(name = "tenant_memberships")
public class TenantMembershipEntity {
    @Id
    private UUID id;
    @Column(nullable = false)
    private UUID tenantId;
    @Column(nullable = false)
    private String subject; // api-key label or OIDC sub/email
    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Role role = Role.ANALYST;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getSubject() { return subject; }
    public void setSubject(String subject) { this.subject = subject; }
    public Role getRole() { return role; }
    public void setRole(Role role) { this.role = role; }
}
