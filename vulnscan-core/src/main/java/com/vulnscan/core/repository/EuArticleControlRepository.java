package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuArticleControlEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface EuArticleControlRepository extends JpaRepository<EuArticleControlEntity, UUID> {
    List<EuArticleControlEntity> findByArticleIdOrderByControlCodeAsc(UUID articleId);
    List<EuArticleControlEntity> findByTenantIdOrderByControlCodeAsc(UUID tenantId);
    List<EuArticleControlEntity> findAllByOrderByControlCodeAsc();
    Optional<EuArticleControlEntity> findByArticleIdAndControlCode(UUID articleId, String controlCode);
}
