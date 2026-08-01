package com.vulnscan.core.repository;

import com.vulnscan.core.entity.HostVulnEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface HostVulnRepository extends JpaRepository<HostVulnEntity, UUID> {
    Optional<HostVulnEntity> findByProviderAndHostnameAndCveId(String provider, String hostname, String cveId);

    List<HostVulnEntity> findTop200ByOrderByCreatedAtDesc();

    List<HostVulnEntity> findByHostnameIgnoreCase(String hostname);

    long countBySeverity(String severity);
}
