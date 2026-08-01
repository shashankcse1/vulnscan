package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EdrPolicyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface EdrPolicyRepository extends JpaRepository<EdrPolicyEntity, UUID> {
    Optional<EdrPolicyEntity> findByProviderAndExternalId(String provider, String externalId);

    List<EdrPolicyEntity> findAllByOrderByNameAsc();
}
