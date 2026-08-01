package com.vulnscan.engine.builtin;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

class BuiltinZeroTrustEngineTest {

    @TempDir
    Path dir;

    @Test
    void flagsUnprotectedOpenApiOperations() throws Exception {
        Files.writeString(dir.resolve("openapi.yaml"), """
                openapi: 3.0.3
                info:
                  title: demo
                  version: 1.0.0
                paths:
                  /api/v1/payments:
                    post:
                      responses:
                        "201":
                          description: created
                  /admin/refunds:
                    post:
                      responses:
                        "200":
                          description: ok
                """);

        List<FindingDraft> findings = new BuiltinZeroTrustEngine().analyze(dir);
        assertTrue(findings.stream().anyMatch(f ->
                f.getCategory() == FindingCategory.ZERO_TRUST
                        && "ZT_UNPROTECTED_API".equals(f.getSubCategory())
                        && f.getTitle().contains("/api/v1/payments")));
        assertTrue(findings.stream().anyMatch(f ->
                f.getTitle().contains("no security schemes")
                        || f.getTitle().contains("OpenAPI defines no security schemes")));
    }

    @Test
    void intentionalPublicOpenApiIsInfoNotCritical() throws Exception {
        Files.writeString(dir.resolve("openapi.json"), """
                {
                  "openapi": "3.0.3",
                  "info": { "title": "demo", "version": "1.0.0" },
                  "components": {
                    "securitySchemes": {
                      "BearerAuth": { "type": "http", "scheme": "bearer" }
                    }
                  },
                  "security": [ { "BearerAuth": [] } ],
                  "paths": {
                    "/health": {
                      "get": {
                        "security": [],
                        "tags": ["public"],
                        "summary": "Liveness probe",
                        "responses": { "200": { "description": "ok" } }
                      }
                    },
                    "/api/v1/orders": {
                      "post": {
                        "responses": { "201": { "description": "created" } }
                      }
                    }
                  }
                }
                """);

        List<FindingDraft> findings = new BuiltinZeroTrustEngine().analyze(dir);
        assertTrue(findings.stream().anyMatch(f ->
                "ZT_INTENTIONAL_PUBLIC".equals(f.getSubCategory())
                        && f.getSeverity() == Severity.INFO
                        && f.getTitle().contains("/health")),
                () -> findings.stream().map(f -> f.getSubCategory() + ":" + f.getTitle()).toList().toString());
        // /orders inherits global BearerAuth — not an unprotected finding
        assertTrue(findings.stream().noneMatch(f ->
                "ZT_UNPROTECTED_API".equals(f.getSubCategory())
                        && f.getTitle().contains("/api/v1/orders")));
    }

    @Test
    void flagsOpenIngressWithoutAuth() throws Exception {
        Files.writeString(dir.resolve("ingress.yaml"), """
                apiVersion: networking.k8s.io/v1
                kind: Ingress
                metadata:
                  name: open-api
                spec:
                  rules:
                    - host: api.example.com
                      http:
                        paths:
                          - path: /
                            pathType: Prefix
                            backend:
                              service:
                                name: api
                                port:
                                  number: 80
                """);

        List<FindingDraft> findings = new BuiltinZeroTrustEngine().analyze(dir);
        assertTrue(findings.stream().anyMatch(f ->
                f.getCategory() == FindingCategory.ZERO_TRUST
                        && f.getTitle().toLowerCase().contains("ingress")
                        && f.getTitle().toLowerCase().contains("auth")));
    }

    @Test
    void flagsHttpRouteWithoutAuthAndMeshWithoutAuthz() throws Exception {
        Files.writeString(dir.resolve("httproute.yaml"), """
                apiVersion: gateway.networking.k8s.io/v1
                kind: HTTPRoute
                metadata:
                  name: api
                spec:
                  parentRefs:
                    - name: edge
                  rules:
                    - matches:
                        - path:
                            type: PathPrefix
                            value: /api
                """);
        Files.writeString(dir.resolve("peerauth.yaml"), """
                apiVersion: security.istio.io/v1
                kind: PeerAuthentication
                metadata:
                  name: default
                spec:
                  mtls:
                    mode: PERMISSIVE
                """);

        List<FindingDraft> findings = new BuiltinZeroTrustEngine().analyze(dir);
        assertTrue(findings.stream().anyMatch(f -> "ZT_GATEWAY".equals(f.getSubCategory())));
        assertTrue(findings.stream().anyMatch(f -> "ZT_MESH_AUTHZ".equals(f.getSubCategory())));
        assertTrue(findings.stream().anyMatch(f -> "ZT_MESH_MTLS".equals(f.getSubCategory())));
    }

    @Test
    void flagsFastApiUnprotectedRoute() throws Exception {
        Files.writeString(dir.resolve("main.py"), """
                from fastapi import FastAPI
                app = FastAPI()

                @app.post("/api/v1/payments")
                def pay():
                    return {"ok": True}
                """);

        List<FindingDraft> findings = new BuiltinZeroTrustEngine().analyze(dir);
        assertTrue(findings.stream().anyMatch(f ->
                "ZT_UNPROTECTED_API".equals(f.getSubCategory())
                        && f.getTitle().toLowerCase().contains("fastapi")
                        && f.getTitle().contains("/api/v1/payments")));
    }
}
