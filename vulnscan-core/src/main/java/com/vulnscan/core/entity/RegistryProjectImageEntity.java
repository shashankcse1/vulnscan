package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 31 — last-seen image/tag cache for a Harbor-lite registry project. */
@Entity
@Table(name = "registry_project_images")
public class RegistryProjectImageEntity {
    @Id
    private UUID id;
    @Column(nullable = false)
    private UUID projectId;
    @Column(nullable = false, length = 1024)
    private String imageRef;
    @Column(length = 255)
    private String tag;
    @Column(length = 255)
    private String digest;
    private Instant lastSeenAt = Instant.now();
    /** Wave 85 — Harbor immutable tag cue (control plane). */
    @Column(nullable = false)
    private boolean immutable = false;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getProjectId() { return projectId; }
    public void setProjectId(UUID projectId) { this.projectId = projectId; }
    public String getImageRef() { return imageRef; }
    public void setImageRef(String imageRef) { this.imageRef = imageRef; }
    public String getTag() { return tag; }
    public void setTag(String tag) { this.tag = tag; }
    public String getDigest() { return digest; }
    public void setDigest(String digest) { this.digest = digest; }
    public Instant getLastSeenAt() { return lastSeenAt; }
    public void setLastSeenAt(Instant lastSeenAt) { this.lastSeenAt = lastSeenAt; }
    public boolean isImmutable() { return immutable; }
    public void setImmutable(boolean immutable) { this.immutable = immutable; }
}
