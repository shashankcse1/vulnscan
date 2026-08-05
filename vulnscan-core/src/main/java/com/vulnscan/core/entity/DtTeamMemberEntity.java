package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 81 — Dependency-Track team member row. */
@Entity
@Table(name = "dt_team_members")
public class DtTeamMemberEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false)
    private UUID teamId;
    @Column(nullable = false, length = 255)
    private String username;
    @Column(length = 255)
    private String email;
    @Column(nullable = false, length = 32)
    private String source = "SEED";
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public UUID getTeamId() { return teamId; }
    public void setTeamId(UUID teamId) { this.teamId = teamId; }
    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }
    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
