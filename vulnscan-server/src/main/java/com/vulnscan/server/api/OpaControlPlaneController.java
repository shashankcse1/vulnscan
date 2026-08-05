package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.policy.OpaControlPlaneService;
import com.vulnscan.engine.service.ScanService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.Map;
import java.util.UUID;

/**
 * Wave 90 — OPA control-plane deepen lite.
 */
@RestController
@RequestMapping("/api/v1")
public class OpaControlPlaneController {

    private final OpaControlPlaneService opaControlPlaneService;
    private final ScanService scanService;

    public OpaControlPlaneController(OpaControlPlaneService opaControlPlaneService, ScanService scanService) {
        this.opaControlPlaneService = opaControlPlaneService;
        this.scanService = scanService;
    }

    @GetMapping("/policies/opa/packs")
    public Map<String, Object> listPacks(@RequestParam(required = false) String q,
                                         @RequestParam(required = false) Boolean bound,
                                         @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return opaControlPlaneService.listPacks(AuthContext.tenantId(), q, bound, limit);
    }

    @GetMapping("/policies/opa/packs/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return opaControlPlaneService.summary(AuthContext.tenantId());
    }

    @PostMapping("/policies/opa/packs/sync")
    public Map<String, Object> sync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return opaControlPlaneService.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/policies/opa/packs")
    public Map<String, Object> create(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        try {
            return opaControlPlaneService.createPack(body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/policies/opa/packs/{id}/bind")
    public Map<String, Object> bind(@PathVariable("id") UUID id,
                                    @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return opaControlPlaneService.bind(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/policies/opa/packs/{id}/evaluate")
    public Map<String, Object> evaluate(@PathVariable("id") UUID id,
                                        @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return opaControlPlaneService.evaluate(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/policies/opa/decisions")
    public Map<String, Object> decisions(@RequestParam(required = false) UUID applicationId,
                                         @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return opaControlPlaneService.listDecisions(AuthContext.tenantId(), applicationId, limit);
    }

    @GetMapping("/applications/{id}/opa-pack")
    public Map<String, Object> getAppPack(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return opaControlPlaneService.getAppPack(id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @PutMapping("/applications/{id}/opa-pack")
    public Map<String, Object> putAppPack(@PathVariable("id") UUID id,
                                          @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return opaControlPlaneService.putAppPack(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    /** Wave 90 — scan OPA gate with catalog pack + decision log. */
    @PostMapping("/scans/{id}/gate/opa/catalog")
    public Map<String, Object> scanGateCatalog(@PathVariable("id") UUID id,
                                               @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        scanService.get(id)
                .filter(j -> scanService.visibleToTenant(j, AuthContext.tenantId()))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Scan not found"));
        return opaControlPlaneService.evaluateScan(id, body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }
}
