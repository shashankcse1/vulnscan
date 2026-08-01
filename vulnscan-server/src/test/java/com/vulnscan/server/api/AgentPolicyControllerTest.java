package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.engine.agent.AgentPolicyService;
import com.vulnscan.engine.service.ScanService;
import com.vulnscan.server.security.AuthContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit coverage for {@link AgentPolicyController} forwarding the request body's {@code options}
 * map (and top-level {@code tags}) into {@link ScanService}, rather than dropping them — see
 * DESIGN "Enhancement wave 4". Uses Mockito directly (no Spring context) since the controller
 * has no other collaborators worth booting a full MockMvc context for.
 */
class AgentPolicyControllerTest {

    private final ScanService scanService = mock(ScanService.class);
    private final AgentPolicyService agentPolicyService = mock(AgentPolicyService.class);
    private final AgentPolicyController controller = new AgentPolicyController(agentPolicyService, scanService);

    @AfterEach
    void clearAuth() {
        AuthContext.clear();
    }

    private static ScanJobEntity job(ScanTargetType type, String target) {
        ScanJobEntity j = new ScanJobEntity();
        j.setId(UUID.randomUUID());
        j.setTargetType(type);
        j.setTarget(target);
        j.setStatus(ScanStatus.QUEUED);
        j.setCreatedAt(Instant.now());
        return j;
    }

    @Test
    void registryScanForwardsOptionsMapAndTags() {
        AuthContext.set("tester", Role.ANALYST, null);
        ScanJobEntity created = job(ScanTargetType.REGISTRY, "docker.io/library/alpine:latest");
        when(scanService.createScan(eq(ScanTargetType.REGISTRY), eq("docker.io/library/alpine:latest"),
                any(), isNull())).thenReturn(created);

        controller.scanRegistry(Map.of(
                "target", "docker.io/library/alpine:latest",
                "tags", "team:security",
                "options", Map.of("insecure", "true", "platform", "linux/amd64")));

        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, String>> captor = ArgumentCaptor.forClass(Map.class);
        verify(scanService).createScan(eq(ScanTargetType.REGISTRY), eq("docker.io/library/alpine:latest"),
                captor.capture(), isNull());
        verify(scanService).executeAsync(created.getId());
        Map<String, String> options = captor.getValue();
        assertEquals("team:security", options.get("tags"));
        assertEquals("true", options.get("insecure"));
        assertEquals("linux/amd64", options.get("platform"));
    }

    @Test
    void importForwardsOptionsMapAndFormatAndTags() {
        AuthContext.set("tester", Role.ANALYST, null);
        ScanJobEntity created = job(ScanTargetType.IMPORT, "/tmp/report.json");
        when(scanService.createAndRun(eq(ScanTargetType.IMPORT), eq("/tmp/report.json"),
                any(), isNull())).thenReturn(created);

        controller.createImport(Map.of(
                "target", "/tmp/report.json",
                "format", "trivy",
                "tags", "team:appsec",
                "wait", true,
                "options", Map.of("strict", "true")));

        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, String>> captor = ArgumentCaptor.forClass(Map.class);
        verify(scanService).createAndRun(eq(ScanTargetType.IMPORT), eq("/tmp/report.json"),
                captor.capture(), isNull());
        Map<String, String> options = captor.getValue();
        assertEquals("trivy", options.get("format"));
        assertEquals("team:appsec", options.get("tags"));
        assertEquals("true", options.get("strict"));
    }

    @Test
    void registryScanRejectsBlankTarget() {
        AuthContext.set("tester", Role.ANALYST, null);
        var response = controller.scanRegistry(Map.of("target", ""));
        assertEquals(400, response.getStatusCode().value());
    }
}
