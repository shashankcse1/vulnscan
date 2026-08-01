package com.vulnscan.engine.builtin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Zero Trust gap analyzer — emphasizes open/unprotected APIs and missing ZT controls.
 * Works on OpenAPI/Swagger, Kubernetes Ingress/Gateway/Istio manifests, and common framework route code.
 */
@Component
public class BuiltinZeroTrustEngine {

    private static final Logger log = LoggerFactory.getLogger(BuiltinZeroTrustEngine.class);

    private static final String ENGINE = "builtin-zero-trust@0.2";

    private static final Pattern SPRING_MAPPING = Pattern.compile(
            "@(Get|Post|Put|Delete|Patch|Request)Mapping\\s*\\(\\s*(?:value\\s*=\\s*)?[\"']([^\"']+)[\"']");
    private static final Pattern EXPRESS_ROUTE = Pattern.compile(
            "(?i)\\.(get|post|put|delete|patch)\\s*\\(\\s*[\"']([^\"']+)[\"']");
    private static final Pattern FASTAPI_ROUTE = Pattern.compile(
            "(?i)@app\\.(get|post|put|delete|patch)\\s*\\(\\s*[\"']([^\"']+)[\"']");
    private static final Pattern FLASK_ROUTE = Pattern.compile(
            "(?i)@app\\.route\\s*\\(\\s*[\"']([^\"']+)[\"']");
    private static final Pattern PREAUTHORIZE = Pattern.compile(
            "@PreAuthorize|@Secured|@RolesAllowed|@Authorize|\\[Authorize\\]|Depends\\(\\s*[^)]*auth");
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final ObjectMapper YAML = new ObjectMapper(new YAMLFactory());

    public List<FindingDraft> analyze(Path root) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!Files.exists(root)) {
            return findings;
        }

        try (Stream<Path> walk = Files.walk(root, 8)) {
            List<Path> files = walk.filter(Files::isRegularFile)
                    .filter(this::interesting)
                    .limit(5000)
                    .toList();

            boolean anyNetworkPolicy = false;
            boolean anyAuthzAnnotationInCode = false;
            boolean anyAuthorizationPolicy = false;
            boolean anyPeerAuthStrict = false;
            boolean anyGateway = false;
            boolean anyHttpRoute = false;
            boolean seenMeshHints = false;

            for (Path file : files) {
                String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
                String rel = root.relativize(file).toString();

                if (name.contains("openapi") || name.contains("swagger")
                        || name.endsWith(".yaml") || name.endsWith(".yml") || name.endsWith(".json")) {
                    findings.addAll(analyzeOpenApi(root, file));
                }

                if (name.endsWith(".yaml") || name.endsWith(".yml")) {
                    String content = Files.readString(file);
                    String lower = content.toLowerCase(Locale.ROOT);
                    if (content.contains("kind: NetworkPolicy")) {
                        anyNetworkPolicy = true;
                    }
                    if (lower.contains("kind: authorizationpolicy")) {
                        anyAuthorizationPolicy = true;
                        seenMeshHints = true;
                    }
                    if (lower.contains("kind: peerauthentication")) {
                        seenMeshHints = true;
                        if (lower.contains("mode: strict") || lower.contains("mode: \"strict\"")) {
                            anyPeerAuthStrict = true;
                        }
                    }
                    if (lower.contains("kind: gateway")
                            && (lower.contains("gateway.networking.k8s.io")
                            || lower.contains("networking.istio.io"))) {
                        anyGateway = true;
                    }
                    if (lower.contains("kind: httproute")) {
                        anyHttpRoute = true;
                    }
                    if (lower.contains("istio.io/") || lower.contains("security.istio.io")) {
                        seenMeshHints = true;
                    }
                    findings.addAll(analyzeKubeExposure(rel, content));
                }

                if (isSource(name)) {
                    String content = Files.readString(file);
                    if (PREAUTHORIZE.matcher(content).find()) {
                        anyAuthzAnnotationInCode = true;
                    }
                    findings.addAll(analyzeCodeRoutes(rel, content));
                }
            }

            if (!anyNetworkPolicy && files.stream().anyMatch(p -> {
                String n = p.getFileName().toString().toLowerCase(Locale.ROOT);
                return n.endsWith(".yaml") || n.endsWith(".yml");
            })) {
                findings.add(zt("No NetworkPolicy manifests found",
                        "ZT_NETWORK_SEGMENTATION",
                        Severity.HIGH,
                        root.toString(),
                        "Missing micro-segmentation — east-west traffic is implicitly trusted.",
                        "Add default-deny NetworkPolicies and allow only required flows."));
            }

            if (anyHttpRoute && !anyGateway) {
                findings.add(zt("HTTPRoute present without Gateway manifest",
                        "ZT_GATEWAY",
                        Severity.MEDIUM,
                        root.toString(),
                        "Gateway API routes exist but no Gateway was found — edge trust boundary may be incomplete in-repo.",
                        "Commit Gateway + HTTPRoute together; attach authn filters/ExtensionRef where required."));
            }

            if (seenMeshHints && !anyAuthorizationPolicy) {
                findings.add(zt("Service mesh hints without AuthorizationPolicy",
                        "ZT_MESH_AUTHZ",
                        Severity.HIGH,
                        root.toString(),
                        "Istio/mesh markers found but no AuthorizationPolicy — mTLS alone does not authorize callers.",
                        "Add AuthorizationPolicy default-deny and allow only authenticated principals/paths."));
            }

            if (seenMeshHints && !anyPeerAuthStrict) {
                findings.add(zt("Mesh present without PeerAuthentication STRICT",
                        "ZT_MESH_MTLS",
                        Severity.MEDIUM,
                        root.toString(),
                        "No PeerAuthentication STRICT mode found — plaintext sidecars may still be accepted.",
                        "Set PeerAuthentication mtls.mode: STRICT in the mesh/namespace."));
            }

            if (!anyAuthzAnnotationInCode && files.stream().anyMatch(p -> isSource(p.getFileName().toString()))) {
                boolean hasApiFindings = findings.stream().anyMatch(f ->
                        "ZT_UNPROTECTED_API".equals(f.getSubCategory()));
                if (hasApiFindings) {
                    findings.add(zt("No method-level authorization annotations detected in source",
                            "ZT_IDENTITY_AUTHZ",
                            Severity.MEDIUM,
                            root.toString(),
                            "APIs appear without @PreAuthorize/@Secured/@RolesAllowed (or equivalent).",
                            "Enforce authorization on every mutating/sensitive operation."));
                }
            }
        } catch (Exception e) {
            findings.add(zt("Zero Trust analysis incomplete",
                    "ZT_ERROR",
                    Severity.INFO,
                    root.toString(),
                    e.getMessage(),
                    "Retry with a readable project/manifests path."));
        }

        if (findings.isEmpty()) {
            findings.add(zt("No Zero Trust gaps matched in scanned tree",
                    "ZT_OK",
                    Severity.INFO,
                    root.toString(),
                    "No unprotected API or ZT control gaps matched current rules.",
                    "Continue monitoring; expand with live cluster inventory when available."));
        }
        return findings;
    }

    private List<FindingDraft> analyzeOpenApi(Path root, Path file) {
        List<FindingDraft> findings = new ArrayList<>();
        try {
            String raw = Files.readString(file);
            if (!raw.contains("openapi") && !raw.contains("swagger") && !raw.contains("paths")) {
                return findings;
            }
            JsonNode doc;
            try {
                doc = file.getFileName().toString().endsWith(".json") ? JSON.readTree(raw) : YAML.readTree(raw);
            } catch (Exception e) {
                log.warn("Failed to parse OpenAPI/Swagger document {} as {}: {}", file,
                        file.getFileName().toString().endsWith(".json") ? "JSON" : "YAML", e.getMessage());
                return findings;
            }
            if (!doc.has("paths")) {
                return findings;
            }

            boolean hasGlobalSecurity = doc.has("security") && doc.get("security").isArray()
                    && !doc.get("security").isEmpty();
            boolean hasSecuritySchemes = doc.path("components").path("securitySchemes").size() > 0
                    || doc.path("securityDefinitions").size() > 0;

            if (!hasSecuritySchemes) {
                findings.add(zt("OpenAPI defines no security schemes",
                        "ZT_UNPROTECTED_API",
                        Severity.CRITICAL,
                        root.relativize(file).toString(),
                        "API contract has no securitySchemes/securityDefinitions — callers are treated as trusted.",
                        "Define oauth2/http bearer/apiKey schemes and require them on all non-public paths."));
            }

            JsonNode paths = doc.get("paths");
            Iterator<Map.Entry<String, JsonNode>> fields = paths.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> pathEntry = fields.next();
                String apiPath = pathEntry.getKey();
                JsonNode methods = pathEntry.getValue();
                if (!methods.isObject()) {
                    continue;
                }
                Iterator<Map.Entry<String, JsonNode>> ops = methods.fields();
                while (ops.hasNext()) {
                    Map.Entry<String, JsonNode> op = ops.next();
                    String method = op.getKey().toLowerCase(Locale.ROOT);
                    if (!List.of("get", "post", "put", "delete", "patch", "head", "options").contains(method)) {
                        continue;
                    }
                    JsonNode operation = op.getValue();
                    JsonNode opSecNode = operation.get("security");
                    boolean opSecurity = opSecNode != null && !opSecNode.isNull();
                    boolean explicitlyPublic = opSecNode != null && opSecNode.isArray() && opSecNode.isEmpty();
                    boolean protectedByGlobal = hasGlobalSecurity && !explicitlyPublic;
                    boolean protectedByOp = opSecNode != null && opSecNode.isArray() && !opSecNode.isEmpty();
                    boolean intentionalPublic = looksIntentionalPublic(operation, apiPath)
                            && (explicitlyPublic || (!hasGlobalSecurity && !protectedByOp));

                    if (intentionalPublic) {
                        findings.add(zt("Intentional anonymous API: " + method.toUpperCase(Locale.ROOT) + " " + apiPath,
                                "ZT_INTENTIONAL_PUBLIC",
                                Severity.INFO,
                                root.relativize(file) + "#" + method.toUpperCase(Locale.ROOT) + " " + apiPath,
                                "OpenAPI marks this operation as security: [] with public/anonymous markers — track as an accepted trust exception.",
                                "Keep a reviewed allowlist of public endpoints; prefer rate limits and WAF at the edge."));
                        continue;
                    }

                    if (!protectedByGlobal && !protectedByOp) {
                        Severity severity = isSensitiveApi(method, apiPath) ? Severity.CRITICAL : Severity.HIGH;
                        String note = explicitlyPublic
                                ? "Operation sets security: [] without public/anonymous markers — treat as open unless reviewed."
                                : "OpenAPI operation has no security requirement (open / anonymous access).";
                        findings.add(zt("Unprotected API operation: " + method.toUpperCase(Locale.ROOT) + " " + apiPath,
                                "ZT_UNPROTECTED_API",
                                severity,
                                root.relativize(file) + "#" + method.toUpperCase(Locale.ROOT) + " " + apiPath,
                                note,
                                "Add security: [ { BearerAuth: [] } ] (or equivalent) unless this is an intentional public endpoint with review."));
                    }
                }
            }
        } catch (Exception e) {
            log.warn("Failed to analyze OpenAPI/Swagger document {}: {}", file, e.getMessage(), e);
        }
        return findings;
    }

    private static boolean looksIntentionalPublic(JsonNode operation, String apiPath) {
        if (operation.path("x-public").asBoolean(false) || operation.path("x-anonymous").asBoolean(false)) {
            return true;
        }
        String blob = (operation.path("summary").asText("") + " "
                + operation.path("description").asText("") + " "
                + operation.path("operationId").asText("") + " "
                + apiPath).toLowerCase(Locale.ROOT);
        if (blob.contains("public") || blob.contains("anonymous") || blob.contains("unauthenticated")
                || blob.contains("health") || blob.contains("ready") || blob.contains("liveness")
                || blob.contains("well-known")) {
            return true;
        }
        JsonNode tags = operation.get("tags");
        if (tags != null && tags.isArray()) {
            for (JsonNode t : tags) {
                String tag = t.asText("").toLowerCase(Locale.ROOT);
                if (tag.contains("public") || tag.equals("health") || tag.equals("anonymous")) {
                    return true;
                }
            }
        }
        String p = apiPath.toLowerCase(Locale.ROOT);
        return p.contains("/health") || p.contains("/ready") || p.contains("/live")
                || p.contains("/.well-known/") || p.endsWith("/public");
    }

    private List<FindingDraft> analyzeKubeExposure(String rel, String content) {
        List<FindingDraft> findings = new ArrayList<>();
        String lower = content.toLowerCase(Locale.ROOT);

        if (lower.contains("kind: ingress")) {
            boolean hasAuth = lower.contains("nginx.ingress.kubernetes.io/auth-url")
                    || lower.contains("nginx.ingress.kubernetes.io/auth-signin")
                    || lower.contains("traefik.ingress.kubernetes.io/router.middlewares")
                    || lower.contains("nginx.ingress.kubernetes.io/auth-type")
                    || lower.contains("envoy.filters.http.jwt_authn")
                    || (lower.contains("istio.io/") && lower.contains("jwt"));
            if (!hasAuth) {
                findings.add(zt("Ingress exposes APIs without auth annotations/middleware",
                        "ZT_UNPROTECTED_API",
                        Severity.CRITICAL,
                        rel,
                        "Kubernetes Ingress has no auth-url/middleware/JWT annotations — edge APIs may be open.",
                        "Require OIDC/JWT/auth-url middleware on Ingress; deny anonymous access by default."));
            }
            if (!lower.contains("tls:") && !lower.contains("secretname:")) {
                findings.add(zt("Ingress missing TLS termination config",
                        "ZT_ENCRYPTION",
                        Severity.HIGH,
                        rel,
                        "Ingress appears without TLS — Zero Trust requires encrypted transport.",
                        "Configure Ingress TLS secrets and redirect HTTP to HTTPS."));
            }
        }

        if (lower.contains("kind: httproute")) {
            boolean hasAuthFilter = lower.contains("extensionref")
                    || lower.contains("requestauthentication")
                    || lower.contains("authorizationpolicy")
                    || lower.contains("filters:") && (lower.contains("jwt") || lower.contains("oidc")
                    || lower.contains("extauth") || lower.contains("externalauth"));
            if (!hasAuthFilter) {
                findings.add(zt("HTTPRoute without auth ExtensionRef/filter evidence",
                        "ZT_GATEWAY",
                        Severity.HIGH,
                        rel,
                        "Gateway API HTTPRoute has no JWT/OIDC/ext-auth filter reference — anonymous L7 access may be allowed.",
                        "Attach Gateway API auth filters or mesh AuthorizationPolicy covering these hostnames/paths."));
            }
        }

        if (lower.contains("kind: gateway")
                && (lower.contains("gateway.networking.k8s.io") || lower.contains("networking.istio.io"))) {
            if (!lower.contains("tls") && !lower.contains("certificateRefs".toLowerCase(Locale.ROOT))
                    && !lower.contains("credentialname")) {
                findings.add(zt("Gateway missing TLS listener evidence",
                        "ZT_ENCRYPTION",
                        Severity.HIGH,
                        rel,
                        "Gateway manifest lacks TLS/certificate refs — edge may terminate plaintext.",
                        "Configure HTTPS listeners with certificateRefs (Gateway API) or credentialName (Istio)."));
            }
        }

        if (lower.contains("kind: authorizationpolicy")
                && lower.contains("action: allow")
                && !lower.contains("principals:")
                && !lower.contains("namespaces:")
                && !lower.contains("paths:")
                && !lower.contains("methods:")) {
            findings.add(zt("AuthorizationPolicy appears overly permissive",
                    "ZT_MESH_AUTHZ",
                    Severity.HIGH,
                    rel,
                    "Allow policy without principal/path constraints effectively trusts the mesh identity plane broadly.",
                    "Scope ALLOW rules to principals, namespaces, and paths; keep a default DENY."));
        }

        if (lower.contains("kind: service") && (lower.contains("type: loadbalancer") || lower.contains("type: nodeport"))) {
            findings.add(zt("Service publicly exposed (LoadBalancer/NodePort)",
                    "ZT_EXPLICIT_TRUST_BOUNDARY",
                    Severity.HIGH,
                    rel,
                    "Workload is reachable beyond the cluster without an explicit Zero Trust gateway pattern.",
                    "Prefer ClusterIP + authenticated Ingress/Gateway API with identity-aware access."));
        }

        if (!lower.contains("kind: serviceaccount")
                && lower.contains("kind: deployment")
                && (!lower.contains("serviceaccountname:") || lower.contains("default"))) {
            if (!lower.contains("automountserviceaccounttoken: false")
                    && !lower.contains("serviceaccountname:")) {
                findings.add(zt("Workload likely uses default ServiceAccount token",
                        "ZT_IDENTITY_WORKLOAD",
                        Severity.MEDIUM,
                        rel,
                        "Default SA tokens broaden implicit trust inside the cluster.",
                        "Use dedicated SA, disable automount when unused, bind least-privilege Roles."));
            }
        }
        return findings;
    }

    private List<FindingDraft> analyzeCodeRoutes(String rel, String content) {
        List<FindingDraft> findings = new ArrayList<>();
        boolean fileHasAuthz = PREAUTHORIZE.matcher(content).find()
                || content.contains("authorize(")
                || content.contains("passport.authenticate")
                || content.contains("RequiresAuthentication")
                || content.contains("@LoginRequired")
                || content.contains("HTTPBearer")
                || content.contains("Security(")
                || content.contains("[Authorize]");
        boolean allowAnonymous = content.contains("[AllowAnonymous]")
                || content.contains("@PermitAll")
                || content.contains("allow_anonymous");

        Matcher spring = SPRING_MAPPING.matcher(content);
        while (spring.find()) {
            String method = spring.group(1);
            String path = spring.group(2);
            if (!fileHasAuthz && !allowAnonymous && isSensitiveApi(method.toLowerCase(Locale.ROOT), path)) {
                findings.add(zt("Code route without nearby authorization: " + method.toUpperCase(Locale.ROOT) + " " + path,
                        "ZT_UNPROTECTED_API",
                        Severity.HIGH,
                        rel + ":" + path,
                        "Controller mapping found without authorization annotations in the same compilation unit.",
                        "Protect with authentication/authorization filters or method security."));
            }
        }

        Matcher express = EXPRESS_ROUTE.matcher(content);
        while (express.find()) {
            String method = express.group(1);
            String path = express.group(2);
            if (!fileHasAuthz && isSensitiveApi(method, path)) {
                findings.add(zt("JS route without auth middleware evidence: " + method.toUpperCase(Locale.ROOT) + " " + path,
                        "ZT_UNPROTECTED_API",
                        Severity.HIGH,
                        rel + ":" + path,
                        "Route registration found without authenticate/authorize middleware in the same file.",
                        "Attach authn/authz middleware before handlers; default deny anonymous access."));
            }
        }

        Matcher fastapi = FASTAPI_ROUTE.matcher(content);
        while (fastapi.find()) {
            String method = fastapi.group(1);
            String path = fastapi.group(2);
            if (!fileHasAuthz && isSensitiveApi(method, path)) {
                findings.add(zt("FastAPI route without Depends/Security evidence: "
                                + method.toUpperCase(Locale.ROOT) + " " + path,
                        "ZT_UNPROTECTED_API",
                        Severity.HIGH,
                        rel + ":" + path,
                        "FastAPI route found without HTTPBearer/Security/Depends auth in the same file.",
                        "Require Security(HTTPBearer()) or equivalent Depends on sensitive routes."));
            }
        }

        Matcher flask = FLASK_ROUTE.matcher(content);
        while (flask.find()) {
            String path = flask.group(1);
            if (!fileHasAuthz && isSensitiveApi("get", path)) {
                findings.add(zt("Flask route without login_required evidence: " + path,
                        "ZT_UNPROTECTED_API",
                        Severity.HIGH,
                        rel + ":" + path,
                        "Flask @app.route found without login_required/auth decorator evidence in the same file.",
                        "Protect mutating/sensitive routes with login_required or equivalent."));
            }
        }
        return findings;
    }

    private boolean isSensitiveApi(String method, String path) {
        String p = path.toLowerCase(Locale.ROOT);
        String m = method.toLowerCase(Locale.ROOT);
        if (p.contains("/admin") || p.contains("/internal") || p.contains("/manage")
                || p.contains("/actuator") || p.contains("/debug") || p.contains("/token")
                || p.contains("/user") || p.contains("/account") || p.contains("/payment")
                || p.contains("/order") || p.contains("/delete") || p.contains("/write")) {
            return true;
        }
        return List.of("post", "put", "delete", "patch").contains(m);
    }

    private FindingDraft zt(String title, String sub, Severity severity, String location,
                            String description, String remediation) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription(description)
                .setSeverity(severity)
                .setCategory(FindingCategory.ZERO_TRUST)
                .setSubCategory(sub)
                .setExposure("ZT_UNPROTECTED_API".equals(sub) || "ZT_GATEWAY".equals(sub)
                        ? Exposure.PUBLIC : Exposure.UNKNOWN)
                .setLocation(location)
                .setRemediation(remediation)
                .setComplianceTags("ZERO-TRUST|" + sub)
                .setEngineUsed(ENGINE)
                .setRawTool("builtin-zero-trust")
                .setFingerprint("zt|" + sub + "|" + title + "|" + location);
    }

    private boolean interesting(Path path) {
        String p = path.toString().replace('\\', '/').toLowerCase(Locale.ROOT);
        if (p.contains("/.git/") || p.contains("/node_modules/") || p.contains("/target/")
                || p.contains("/.venv/") || p.contains("/dist/")) {
            return false;
        }
        String name = path.getFileName().toString().toLowerCase(Locale.ROOT);
        return name.endsWith(".yaml") || name.endsWith(".yml") || name.endsWith(".json")
                || name.endsWith(".java") || name.endsWith(".kt") || name.endsWith(".js")
                || name.endsWith(".ts") || name.endsWith(".py") || name.endsWith(".go")
                || name.endsWith(".cs");
    }

    private boolean isSource(String name) {
        String n = name.toLowerCase(Locale.ROOT);
        return n.endsWith(".java") || n.endsWith(".kt") || n.endsWith(".js")
                || n.endsWith(".ts") || n.endsWith(".py") || n.endsWith(".go")
                || n.endsWith(".cs");
    }
}
