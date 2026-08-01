package com.vulnscan.cli;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.engine.agent.AgentPolicyService;
import com.vulnscan.engine.cnapp.ContinuousCnappService;
import com.vulnscan.engine.policy.QualityGatePolicyLoader;
import com.vulnscan.engine.service.ScanService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit coverage for {@link OssCommands}: local (in-process) {@code registry-scan}/
 * {@code continuous-status} calls straight into engine services, matching the existing
 * {@code import-file}/{@code policies-agents} style, plus the newer HTTP-based
 * {@code issues}/{@code compliance-summary} remote reads (item 18 — see DESIGN "Enhancement
 * wave 4"), exercised here against a tiny loopback {@link HttpServer} instead of a live server.
 */
class OssCommandsTest {

    private final ScanService scanService = mock(ScanService.class);
    private final AgentPolicyService agentPolicyService = mock(AgentPolicyService.class);
    private final ContinuousCnappService continuousCnappService = mock(ContinuousCnappService.class);
    private final QualityGatePolicyLoader qualityGatePolicyLoader = mock(QualityGatePolicyLoader.class);
    private final OssCommands commands = new OssCommands(
            scanService, agentPolicyService, continuousCnappService, qualityGatePolicyLoader);
    private final ObjectMapper mapper = new ObjectMapper();

    private HttpServer server;

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    private static ScanJobEntity job(ScanTargetType type, String target, ScanStatus status) {
        ScanJobEntity j = new ScanJobEntity();
        j.setId(UUID.randomUUID());
        j.setTargetType(type);
        j.setTarget(target);
        j.setStatus(status);
        j.setCreatedAt(Instant.now());
        return j;
    }

    @Test
    void registryScanWaitTrueCallsCreateAndRunWithTags() {
        ScanJobEntity created = job(ScanTargetType.REGISTRY, "docker.io/library/alpine:latest", ScanStatus.COMPLETED);
        when(scanService.createAndRun(eq(ScanTargetType.REGISTRY), eq("docker.io/library/alpine:latest"), any()))
                .thenReturn(created);

        String out = commands.registryScan("docker.io/library/alpine:latest", "team:security", true);

        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, String>> captor = ArgumentCaptor.forClass(Map.class);
        verify(scanService).createAndRun(eq(ScanTargetType.REGISTRY), eq("docker.io/library/alpine:latest"), captor.capture());
        assertEquals("team:security", captor.getValue().get("tags"));
        assertTrue(out.contains(created.getId().toString()));
        assertTrue(out.contains("COMPLETED"));
        verify(scanService, never()).createScan(any(), any(), any());
    }

    @Test
    void registryScanWaitFalseRunsAsync() {
        ScanJobEntity created = job(ScanTargetType.REGISTRY, "docker.io/library/nginx:latest", ScanStatus.QUEUED);
        when(scanService.createScan(eq(ScanTargetType.REGISTRY), eq("docker.io/library/nginx:latest"), any()))
                .thenReturn(created);

        String out = commands.registryScan("docker.io/library/nginx:latest", "", false);

        verify(scanService).executeAsync(created.getId());
        verify(scanService, never()).createAndRun(any(), any(), any());
        assertTrue(out.contains("running async"));
    }

    @Test
    void continuousStatusReturnsServiceStatusAsJson() throws Exception {
        when(continuousCnappService.status()).thenReturn(Map.of(
                "cron", "0 */6 * * *",
                "scheduleCount", 3));

        String out = commands.continuousStatus();

        Map<?, ?> parsed = mapper.readValue(out, Map.class);
        assertEquals("0 */6 * * *", parsed.get("cron"));
        assertEquals(3, ((Number) parsed.get("scheduleCount")).intValue());
    }

    @Test
    void policiesAgentsReturnsPacksAsJson() throws Exception {
        when(agentPolicyService.policyDir()).thenReturn("/opt/vulnscan/policies");
        when(agentPolicyService.defaultPack()).thenReturn("default");
        when(agentPolicyService.listPacks()).thenReturn(List.of(Map.of("id", "default"), Map.of("id", "strict")));

        String out = commands.policiesAgents();

        Map<?, ?> parsed = mapper.readValue(out, Map.class);
        assertEquals("/opt/vulnscan/policies", parsed.get("policyDir"));
        assertEquals("default", parsed.get("defaultPack"));
        assertEquals(2, ((List<?>) parsed.get("packs")).size());
    }

    @Test
    void issuesFetchesFromRemoteServerWithApiKeyHeader() throws Exception {
        AtomicReference<String> seenApiKey = new AtomicReference<>();
        AtomicReference<String> seenPath = new AtomicReference<>();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/v1/cnapp/issues", exchange -> {
            seenPath.set(exchange.getRequestURI().getPath());
            seenApiKey.set(exchange.getRequestHeaders().getFirst("X-API-Key"));
            byte[] body = "{\"issues\":[],\"count\":0}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        String base = "http://127.0.0.1:" + server.getAddress().getPort();

        String out = commands.issues(base, "secret-key");

        assertEquals("/api/v1/cnapp/issues", seenPath.get());
        assertEquals("secret-key", seenApiKey.get());
        Map<?, ?> parsed = mapper.readValue(out, Map.class);
        assertEquals(0, ((Number) parsed.get("count")).intValue());
    }

    @Test
    void complianceSummaryFetchesFromRemoteServer() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/v1/compliance/summary", exchange -> {
            byte[] body = "{\"packs\":[\"cis\"]}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        String base = "http://127.0.0.1:" + server.getAddress().getPort();

        String out = commands.complianceSummary(base, "");

        Map<?, ?> parsed = mapper.readValue(out, Map.class);
        assertEquals(List.of("cis"), parsed.get("packs"));
    }

    @Test
    void issuesSurfacesHttpErrorsWithoutThrowing() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/v1/cnapp/issues", exchange -> {
            byte[] body = "{\"error\":\"Unauthorized\"}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(401, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        String base = "http://127.0.0.1:" + server.getAddress().getPort();

        String out = commands.issues(base, "wrong-key");

        assertTrue(out.contains("401"));
    }
}
