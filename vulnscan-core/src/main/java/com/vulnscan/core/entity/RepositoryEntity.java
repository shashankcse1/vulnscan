package com.vulnscan.core.entity;

import com.vulnscan.core.domain.RepoProvider;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Lob;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "repositories")
public class RepositoryEntity {

    @Id
    private UUID id;

    @Column(nullable = false)
    private String name;

    private String cloneUrl;
    private String htmlUrl;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private RepoProvider provider = RepoProvider.LOCAL;

    private String defaultBranch = "main";
    private String localPath;

    @Column(length = 1024)
    private String languages;

    @Column(length = 1024)
    private String ecosystems;

    @Lob
    private String manifestsJson;

    private boolean monorepo;

    @Lob
    private String subProjectsJson;

    private Instant lastDiscoveredAt = Instant.now();
    private Instant lastScannedAt;

    /** Comma-separated owner handles / emails for finding assignment. */
    @Column(length = 1024)
    private String owners;

    public UUID getId() {
        return id;
    }

    public void setId(UUID id) {
        this.id = id;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public String getCloneUrl() {
        return cloneUrl;
    }

    public void setCloneUrl(String cloneUrl) {
        this.cloneUrl = cloneUrl;
    }

    public String getHtmlUrl() {
        return htmlUrl;
    }

    public void setHtmlUrl(String htmlUrl) {
        this.htmlUrl = htmlUrl;
    }

    public RepoProvider getProvider() {
        return provider;
    }

    public void setProvider(RepoProvider provider) {
        this.provider = provider;
    }

    public String getDefaultBranch() {
        return defaultBranch;
    }

    public void setDefaultBranch(String defaultBranch) {
        this.defaultBranch = defaultBranch;
    }

    public String getLocalPath() {
        return localPath;
    }

    public void setLocalPath(String localPath) {
        this.localPath = localPath;
    }

    public String getLanguages() {
        return languages;
    }

    public void setLanguages(String languages) {
        this.languages = languages;
    }

    public String getEcosystems() {
        return ecosystems;
    }

    public void setEcosystems(String ecosystems) {
        this.ecosystems = ecosystems;
    }

    public String getManifestsJson() {
        return manifestsJson;
    }

    public void setManifestsJson(String manifestsJson) {
        this.manifestsJson = manifestsJson;
    }

    public boolean isMonorepo() {
        return monorepo;
    }

    public void setMonorepo(boolean monorepo) {
        this.monorepo = monorepo;
    }

    public String getSubProjectsJson() {
        return subProjectsJson;
    }

    public void setSubProjectsJson(String subProjectsJson) {
        this.subProjectsJson = subProjectsJson;
    }

    public Instant getLastDiscoveredAt() {
        return lastDiscoveredAt;
    }

    public void setLastDiscoveredAt(Instant lastDiscoveredAt) {
        this.lastDiscoveredAt = lastDiscoveredAt;
    }

    public Instant getLastScannedAt() {
        return lastScannedAt;
    }

    public void setLastScannedAt(Instant lastScannedAt) {
        this.lastScannedAt = lastScannedAt;
    }

    public String getOwners() {
        return owners;
    }

    public void setOwners(String owners) {
        this.owners = owners;
    }
}
