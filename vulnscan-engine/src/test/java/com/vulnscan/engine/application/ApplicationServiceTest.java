package com.vulnscan.engine.application;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RepositoryRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ApplicationServiceTest {

    @Mock ApplicationRepository applicationRepository;
    @Mock FindingRepository findingRepository;
    @Mock RepositoryRepository repositoryRepository;
    @InjectMocks ApplicationService service;

    @Test
    void detailRollsUpOpenFindings() {
        UUID appId = UUID.randomUUID();
        UUID repoId = UUID.randomUUID();
        ApplicationEntity app = new ApplicationEntity();
        app.setId(appId);
        app.setName("payments");
        app.setOwners("platform");
        app.setRepositoryIds(repoId.toString());
        app.setRiskScore(80);

        FindingEntity openCrit = new FindingEntity();
        openCrit.setId(UUID.randomUUID());
        openCrit.setTitle("crit");
        openCrit.setSeverity(Severity.CRITICAL);
        openCrit.setStatus(FindingStatus.OPEN);
        openCrit.setRiskScore(90);
        openCrit.setRepositoryId(repoId);

        FindingEntity fixed = new FindingEntity();
        fixed.setId(UUID.randomUUID());
        fixed.setTitle("fixed");
        fixed.setSeverity(Severity.HIGH);
        fixed.setStatus(FindingStatus.FIXED);
        fixed.setRiskScore(70);
        fixed.setRepositoryId(repoId);

        when(applicationRepository.findById(appId)).thenReturn(Optional.of(app));
        when(findingRepository.findAll()).thenReturn(List.of(openCrit, fixed));
        when(repositoryRepository.findById(repoId)).thenReturn(Optional.empty());

        Map<String, Object> detail = service.detail(appId);
        assertEquals(1, ((Number) detail.get("openFindings")).intValue());
        assertEquals(1L, detail.get("openCritical"));
        assertTrue(((List<?>) detail.get("topFindings")).size() >= 1);
    }
}
