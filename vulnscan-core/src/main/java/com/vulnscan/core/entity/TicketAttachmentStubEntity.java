package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 66 — ticket attachment stub (local/offline; not full Jira binary product). */
@Entity
@Table(name = "ticket_attachment_stubs")
public class TicketAttachmentStubEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 128)
    private String ticketKey;
    @Column(nullable = false, length = 32)
    private String provider = "jira";
    @Column(nullable = false, length = 512)
    private String filename;
    @Column(length = 128)
    private String contentType;
    private Long sizeBytes;
    @Column(length = 1024)
    private String storageRef;
    @Column(nullable = false, length = 32)
    private String mode;
    /** Wave 79 — remote Jira attachment id when known. */
    @Column(length = 64)
    private String jiraAttachmentId;
    /** Wave 79 — browse/download hint (not binary bytes). */
    @Column(length = 1024)
    private String downloadCue;
    private Boolean mimeValidated = false;
    @Column(length = 64)
    private String checksumSha256;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    @Column(length = 255)
    private String createdBy;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getTicketKey() { return ticketKey; }
    public void setTicketKey(String ticketKey) { this.ticketKey = ticketKey; }
    public String getProvider() { return provider; }
    public void setProvider(String provider) { this.provider = provider; }
    public String getFilename() { return filename; }
    public void setFilename(String filename) { this.filename = filename; }
    public String getContentType() { return contentType; }
    public void setContentType(String contentType) { this.contentType = contentType; }
    public Long getSizeBytes() { return sizeBytes; }
    public void setSizeBytes(Long sizeBytes) { this.sizeBytes = sizeBytes; }
    public String getStorageRef() { return storageRef; }
    public void setStorageRef(String storageRef) { this.storageRef = storageRef; }
    public String getMode() { return mode; }
    public void setMode(String mode) { this.mode = mode; }
    public String getJiraAttachmentId() { return jiraAttachmentId; }
    public void setJiraAttachmentId(String jiraAttachmentId) { this.jiraAttachmentId = jiraAttachmentId; }
    public String getDownloadCue() { return downloadCue; }
    public void setDownloadCue(String downloadCue) { this.downloadCue = downloadCue; }
    public Boolean getMimeValidated() { return mimeValidated; }
    public void setMimeValidated(Boolean mimeValidated) { this.mimeValidated = mimeValidated; }
    public String getChecksumSha256() { return checksumSha256; }
    public void setChecksumSha256(String checksumSha256) { this.checksumSha256 = checksumSha256; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public String getCreatedBy() { return createdBy; }
    public void setCreatedBy(String createdBy) { this.createdBy = createdBy; }
}
