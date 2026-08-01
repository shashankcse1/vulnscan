package com.vulnscan.engine.secrets;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.external.ProcessRunner;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Secret lifecycle: rotate / revoke via HashiCorp Vault or AWS Secrets Manager.
 * Complements leak detection — does not store secret values.
 */
@Service
public class SecretLifecycleService {

    private static final Logger log = LoggerFactory.getLogger(SecretLifecycleService.class);

    private final FindingRepository findingRepository;
    private final AuditService auditService;
    private final ProcessRunner processRunner;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    public SecretLifecycleService(FindingRepository findingRepository,
                                  AuditService auditService,
                                  ProcessRunner processRunner) {
        this.findingRepository = findingRepository;
        this.auditService = auditService;
        this.processRunner = processRunner;
    }

    public Map<String, Object> rotate(UUID findingId, String providerHint, String secretPath) {
        FindingEntity f = findingRepository.findById(findingId)
                .orElseThrow(() -> new IllegalArgumentException("Finding not found"));
        if (f.getCategory() != FindingCategory.SECRET) {
            throw new IllegalArgumentException("Only SECRET findings support rotation");
        }
        String provider = resolveProvider(providerHint);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("findingId", findingId.toString());
        result.put("provider", provider);
        result.put("path", secretPath);
        result.put("startedAt", Instant.now().toString());

        switch (provider) {
            case "vault" -> result.putAll(rotateVault(secretPath));
            case "aws-sm" -> result.putAll(rotateAwsSm(secretPath));
            default -> throw new IllegalArgumentException("Unsupported provider: " + provider + " (vault|aws-sm)");
        }
        auditService.record("SECRET_ROTATE", "api", "Finding", findingId.toString(),
                provider + ":" + secretPath + " status=" + result.get("status"));
        f.setRemediation((f.getRemediation() == null ? "" : f.getRemediation() + " | ")
                + "Lifecycle: rotated via " + provider + " at " + Instant.now());
        findingRepository.save(f);
        return result;
    }

    public Map<String, Object> revoke(UUID findingId, String providerHint, String secretPath) {
        FindingEntity f = findingRepository.findById(findingId)
                .orElseThrow(() -> new IllegalArgumentException("Finding not found"));
        String provider = resolveProvider(providerHint);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("findingId", findingId.toString());
        result.put("provider", provider);
        result.put("action", "revoke");
        if ("vault".equals(provider)) {
            result.putAll(revokeVault(secretPath));
        } else if ("aws-sm".equals(provider)) {
            result.putAll(revokeAwsSm(secretPath));
        } else {
            throw new IllegalArgumentException("Unsupported provider: " + provider);
        }
        auditService.record("SECRET_REVOKE", "api", "Finding", findingId.toString(),
                provider + ":" + secretPath);
        return result;
    }

    private String resolveProvider(String hint) {
        if (hint != null && !hint.isBlank()) return hint.toLowerCase();
        if (!env("VAULT_ADDR").isBlank() && !env("VAULT_TOKEN").isBlank()) return "vault";
        if (processRunner.commandExists("aws")) return "aws-sm";
        throw new IllegalStateException("Configure VAULT_ADDR+VAULT_TOKEN or AWS CLI for secret lifecycle");
    }

    private Map<String, Object> rotateVault(String path) {
        String addr = env("VAULT_ADDR").replaceAll("/$", "");
        String token = env("VAULT_TOKEN");
        if (addr.isBlank() || token.isBlank()) {
            throw new IllegalStateException("VAULT_ADDR and VAULT_TOKEN required");
        }
        String mountPath = path == null || path.isBlank()
                ? env("VULNSCAN_VAULT_ROTATE_PATH")
                : path;
        if (mountPath.isBlank()) {
            throw new IllegalArgumentException("secretPath required for Vault rotate");
        }
        try {
            // Prefer database/AWS secrets engine rotate endpoints when path looks like them
            String url;
            if (mountPath.contains("/creds/") || mountPath.endsWith("/rotate")) {
                url = addr + "/v1/" + mountPath.replaceAll("^/", "");
            } else {
                url = addr + "/v1/" + mountPath.replaceAll("^/", "") + "/rotate";
            }
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .timeout(Duration.ofSeconds(30))
                    .header("X-Vault-Token", token)
                    .POST(HttpRequest.BodyPublishers.noBody())
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("httpStatus", resp.statusCode());
            out.put("status", resp.statusCode() < 400 ? "rotated" : "failed");
            if (resp.statusCode() >= 400) {
                out.put("error", truncate(resp.body(), 200));
            }
            return out;
        } catch (Exception e) {
            throw new IllegalStateException("Vault rotate failed: " + e.getMessage(), e);
        }
    }

    private Map<String, Object> revokeVault(String path) {
        String addr = env("VAULT_ADDR").replaceAll("/$", "");
        String token = env("VAULT_TOKEN");
        String lease = path;
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(addr + "/v1/sys/leases/revoke"))
                    .timeout(Duration.ofSeconds(30))
                    .header("X-Vault-Token", token)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"lease_id\":\"" + lease + "\"}"))
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            return Map.of("httpStatus", resp.statusCode(),
                    "status", resp.statusCode() < 400 ? "revoked" : "failed");
        } catch (Exception e) {
            throw new IllegalStateException("Vault revoke failed: " + e.getMessage(), e);
        }
    }

    private Map<String, Object> rotateAwsSm(String secretId) {
        if (secretId == null || secretId.isBlank()) {
            throw new IllegalArgumentException("secretPath (Secrets Manager id/arn) required");
        }
        ProcessRunner.ProcessOutcome out = processRunner.run(List.of(
                "aws", "secretsmanager", "rotate-secret", "--secret-id", secretId, "--output", "json"
        ), 60);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("status", out.success() ? "rotated" : "failed");
        if (out.success()) {
            try {
                JsonNode n = mapper.readTree(out.stdout());
                result.put("arn", n.path("ARN").asText());
                result.put("versionId", n.path("VersionId").asText());
            } catch (Exception ignored) {
            }
        } else {
            result.put("error", truncate(out.stderr(), 200));
            log.debug("AWS SM rotate failed: {}", out.stderr());
        }
        return result;
    }

    private Map<String, Object> revokeAwsSm(String secretId) {
        ProcessRunner.ProcessOutcome out = processRunner.run(List.of(
                "aws", "secretsmanager", "delete-secret", "--secret-id", secretId,
                "--force-delete-without-recovery", "--output", "json"
        ), 60);
        return Map.of("status", out.success() ? "revoked" : "failed",
                "error", out.success() ? "" : truncate(out.stderr(), 200));
    }

    private String env(String k) {
        return System.getenv().getOrDefault(k, "");
    }

    private String truncate(String s, int n) {
        return s == null ? "" : (s.length() <= n ? s : s.substring(0, n) + "…");
    }
}
