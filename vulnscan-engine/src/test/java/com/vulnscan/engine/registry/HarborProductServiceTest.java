package com.vulnscan.engine.registry;

import com.vulnscan.core.entity.RegistryProjectEntity;
import com.vulnscan.core.repository.RegistryGcRunRepository;
import com.vulnscan.core.repository.RegistryProjectImageRepository;
import com.vulnscan.core.repository.RegistryProjectRepository;
import com.vulnscan.core.repository.RegistryReplicationPolicyRepository;
import com.vulnscan.core.repository.RegistryReplicationRunRepository;
import com.vulnscan.core.repository.RegistryRobotRepository;
import com.vulnscan.engine.audit.AuditService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class HarborProductServiceTest {

    @Mock RegistryProjectRepository projectRepository;
    @Mock RegistryProjectImageRepository imageRepository;
    @Mock RegistryRobotRepository robotRepository;
    @Mock RegistryReplicationPolicyRepository policyRepository;
    @Mock RegistryReplicationRunRepository runRepository;
    @Mock RegistryGcRunRepository gcRunRepository;
    @Mock AuditService auditService;
    @InjectMocks HarborProductService service;

    @Test
    void createRobotReturnsTokenOnce() {
        UUID projectId = UUID.randomUUID();
        RegistryProjectEntity p = new RegistryProjectEntity();
        p.setId(projectId);
        p.setName("demo");
        when(projectRepository.findById(projectId)).thenReturn(Optional.of(p));
        when(robotRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        Map<String, Object> out = service.createRobot(projectId,
                Map.of("name", "ci-bot", "scopes", "pull"), "tester");
        assertNotNull(out.get("token"));
        assertTrue(String.valueOf(out.get("token")).startsWith("vsrb_"));
        assertEquals("ci-bot", out.get("name"));
        verify(robotRepository).save(any());
    }

    @Test
    void runGcDryRun() {
        UUID projectId = UUID.randomUUID();
        RegistryProjectEntity p = new RegistryProjectEntity();
        p.setId(projectId);
        p.setName("demo");
        p.setRegistryHost("docker.io");
        p.setProjectPath("library/alpine");
        when(projectRepository.findById(projectId)).thenReturn(Optional.of(p));
        when(imageRepository.findByProjectIdOrderByLastSeenAtDesc(projectId)).thenReturn(List.of());
        when(gcRunRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        Map<String, Object> out = service.runGc(projectId, Map.of("dryRun", true), "tester");
        assertEquals("DRY_RUN", out.get("status"));
        assertEquals(true, out.get("dryRun"));
        ArgumentCaptor<com.vulnscan.core.entity.RegistryGcRunEntity> cap =
                ArgumentCaptor.forClass(com.vulnscan.core.entity.RegistryGcRunEntity.class);
        verify(gcRunRepository).save(cap.capture());
        assertTrue(cap.getValue().isDryRun());
    }
}
