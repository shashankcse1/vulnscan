package com.vulnscan.core.repository;

import com.vulnscan.core.entity.RepositoryEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface RepositoryRepository extends JpaRepository<RepositoryEntity, UUID> {
    Optional<RepositoryEntity> findByLocalPath(String localPath);

    List<RepositoryEntity> findByLanguagesContainingIgnoreCase(String language);

    List<RepositoryEntity> findByEcosystemsContainingIgnoreCase(String ecosystem);
}
