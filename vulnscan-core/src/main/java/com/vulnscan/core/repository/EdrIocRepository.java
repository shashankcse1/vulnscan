package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EdrIocEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface EdrIocRepository extends JpaRepository<EdrIocEntity, UUID> {
    Optional<EdrIocEntity> findByProviderAndValue(String provider, String value);

    List<EdrIocEntity> findTop200ByOrderByCreatedAtDesc();
}
