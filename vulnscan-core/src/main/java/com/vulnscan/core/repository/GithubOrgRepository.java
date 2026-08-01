package com.vulnscan.core.repository;

import com.vulnscan.core.entity.GithubOrgEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface GithubOrgRepository extends JpaRepository<GithubOrgEntity, UUID> {
    Optional<GithubOrgEntity> findByTenantIdAndOrgLoginIgnoreCase(UUID tenantId, String orgLogin);
    Optional<GithubOrgEntity> findByOrgLoginIgnoreCase(String orgLogin);
    List<GithubOrgEntity> findByTenantIdOrderByOrgLoginAsc(UUID tenantId);
    List<GithubOrgEntity> findAllByOrderByOrgLoginAsc();
}
