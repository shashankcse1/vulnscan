package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.cnapp.AsmWarehouseService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.Map;

/**
 * Wave 89 — ASM warehouse deepen lite (catalog / rollups / export / retention).
 */
@RestController
@RequestMapping("/api/v1/cnapp/asm/warehouse")
public class AsmWarehouseController {

    private final AsmWarehouseService asmWarehouseService;

    public AsmWarehouseController(AsmWarehouseService asmWarehouseService) {
        this.asmWarehouseService = asmWarehouseService;
    }

    @GetMapping("/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return asmWarehouseService.summary(AuthContext.tenantId());
    }

    @GetMapping("/assets")
    public Map<String, Object> assets(@RequestParam(required = false) String q,
                                      @RequestParam(required = false) String provider,
                                      @RequestParam(required = false) String tag,
                                      @RequestParam(required = false) Boolean publicOnly,
                                      @RequestParam(required = false) Integer minRisk,
                                      @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return asmWarehouseService.listAssets(AuthContext.tenantId(), q, provider, tag,
                publicOnly, minRisk, limit);
    }

    @GetMapping("/rollups")
    public Map<String, Object> rollups(@RequestParam(defaultValue = "provider") String by,
                                       @RequestParam(defaultValue = "90") int days,
                                       @RequestParam(defaultValue = "25") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return asmWarehouseService.rollups(AuthContext.tenantId(), by, days, limit);
    }

    @GetMapping("/query")
    public Map<String, Object> query(@RequestParam(required = false) String q,
                                     @RequestParam(defaultValue = "90") int days,
                                     @RequestParam(required = false) String batchId,
                                     @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return asmWarehouseService.query(AuthContext.tenantId(), q, days, batchId, limit);
    }

    @GetMapping("/export")
    public Map<String, Object> export(@RequestParam(defaultValue = "json") String format,
                                      @RequestParam(defaultValue = "90") int days,
                                      @RequestParam(defaultValue = "200") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return asmWarehouseService.export(AuthContext.tenantId(), format, days, limit);
    }

    @PostMapping("/sync")
    public Map<String, Object> sync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return asmWarehouseService.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/retention-policy")
    public Map<String, Object> getRetention() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return asmWarehouseService.getRetentionPolicy(AuthContext.tenantId());
    }

    @PutMapping("/retention-policy")
    public Map<String, Object> putRetention(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        try {
            return asmWarehouseService.putRetentionPolicy(body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/retention-policy/execute")
    public Map<String, Object> executeRetention(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return asmWarehouseService.executeRetention(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }
}
