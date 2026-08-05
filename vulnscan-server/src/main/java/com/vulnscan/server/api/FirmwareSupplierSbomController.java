package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.supplychain.FirmwareSupplierSbomService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/** Wave 130 — Firmware / supplier SBOM merge + CRA evidence lite. */
@RestController
@RequestMapping("/api/v1/supply-chain/firmware-sbom")
public class FirmwareSupplierSbomController {

    private final FirmwareSupplierSbomService service;

    public FirmwareSupplierSbomController(FirmwareSupplierSbomService service) {
        this.service = service;
    }

    @GetMapping("/devices")
    public Map<String, Object> listDevices(@RequestParam(required = false) String q,
                                           @RequestParam(required = false) Boolean bound,
                                           @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.listDevices(AuthContext.tenantId(), q, bound, limit));
    }

    @GetMapping("/devices/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.summary(AuthContext.tenantId()));
    }

    @PostMapping("/devices/sync")
    public Map<String, Object> syncDevices(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.syncDevices(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/devices/{id}/bind")
    public Map<String, Object> bindDevice(@PathVariable("id") UUID id,
                                          @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return wrap(service.bindDevice(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject()));
        } catch (IllegalArgumentException e) {
            String msg = e.getMessage() == null ? "bad request" : e.getMessage();
            HttpStatus st = msg.toLowerCase().contains("not found") ? HttpStatus.NOT_FOUND : HttpStatus.BAD_REQUEST;
            throw new ResponseStatusException(st, msg);
        }
    }

    @GetMapping("/suppliers")
    public Map<String, Object> listSuppliers(@RequestParam(required = false) String q,
                                             @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.listSuppliers(AuthContext.tenantId(), q, limit));
    }

    @PostMapping("/suppliers/sync")
    public Map<String, Object> syncSuppliers(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.syncSuppliers(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/merge")
    public Map<String, Object> merge(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return wrap(service.merge(body, AuthContext.tenantId(), AuthContext.subject()));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    e.getMessage() == null ? "bad request" : e.getMessage());
        }
    }

    @PostMapping("/pull-mapped")
    public Map<String, Object> pullMapped(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.pullMapped(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @GetMapping("/merges")
    public Map<String, Object> listMerges(@RequestParam(required = false) UUID firmwareSbomId,
                                          @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.listMerges(AuthContext.tenantId(), firmwareSbomId, limit));
    }

    @GetMapping("/merges/{id}")
    public Map<String, Object> getMerge(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return wrap(service.getMerge(id, AuthContext.tenantId()));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND,
                    e.getMessage() == null ? "not found" : e.getMessage());
        }
    }

    @GetMapping("/cache/lookup")
    public Map<String, Object> cacheLookup(@RequestParam(required = false) String deviceModel,
                                           @RequestParam(required = false) String name) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.cacheLookup(AuthContext.tenantId(), deviceModel, name));
    }

    @GetMapping("/evidence")
    public Map<String, Object> evidence() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.evidence(AuthContext.tenantId()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("firmwareSbom", data);
        return out;
    }
}
