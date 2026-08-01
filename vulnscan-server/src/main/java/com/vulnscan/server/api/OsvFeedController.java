package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.osv.OsvFeedService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Wave 76 — OSV.dev batch query cache / feed lite.
 */
@RestController
@RequestMapping("/api/v1/osv")
public class OsvFeedController {

    private final OsvFeedService osvFeedService;

    public OsvFeedController(OsvFeedService osvFeedService) {
        this.osvFeedService = osvFeedService;
    }

    @PostMapping("/query")
    public Map<String, Object> query(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return osvFeedService.query(body == null ? Map.of() : body, AuthContext.tenantId());
    }

    @PostMapping("/querybatch")
    public Map<String, Object> queryBatch(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return osvFeedService.queryBatch(body == null ? Map.of() : body, AuthContext.tenantId());
    }

    @GetMapping("/vulns/{id}")
    public Map<String, Object> vuln(@PathVariable("id") String id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return osvFeedService.getVuln(id);
    }

    @GetMapping("/cache")
    public Map<String, Object> cache(@RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return osvFeedService.listCache(limit);
    }

    @GetMapping("/cache/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return osvFeedService.summary();
    }

    @PostMapping("/cache/warmup")
    public Map<String, Object> warmup(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return osvFeedService.warmup(body == null ? Map.of() : body, AuthContext.tenantId());
    }

    @PostMapping("/cache/purge")
    public Map<String, Object> purge(@RequestParam(defaultValue = "false") boolean expiredOnly) {
        AuthContext.requireAtLeast(Role.ADMIN);
        return osvFeedService.purge(expiredOnly);
    }

    @PostMapping("/cache/seed")
    public Map<String, Object> seed(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return osvFeedService.seed(body == null ? Map.of() : body, AuthContext.tenantId());
    }
}
