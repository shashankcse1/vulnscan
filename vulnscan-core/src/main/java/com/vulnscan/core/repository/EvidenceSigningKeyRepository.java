package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EvidenceSigningKeyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface EvidenceSigningKeyRepository extends JpaRepository<EvidenceSigningKeyEntity, UUID> {
    Optional<EvidenceSigningKeyEntity> findFirstByActiveTrueOrderByCreatedAtDesc();
    Optional<EvidenceSigningKeyEntity> findByKeyId(String keyId);
    List<EvidenceSigningKeyEntity> findAllByOrderByCreatedAtDesc();
}
