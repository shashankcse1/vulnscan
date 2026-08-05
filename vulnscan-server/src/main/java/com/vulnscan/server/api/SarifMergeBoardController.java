package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.ci.SarifMergeBoardService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Wave 303/304 — SARIF merge board + EU article tags. */
@RestController
@RequestMapping("/api/v1/aspm/sarif-merge")
public class SarifMergeBoardController {

    private final SarifMergeBoardService service;

    public SarifMergeBoardController(SarifMergeBoardService service) {
        this.service = service;
    }

    @PostMapping("/sync")
    public Map<String, Object> sync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.sync(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/ingest")
    public Map<String, Object> ingest(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.ingest(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @GetMapping("/board")
    public Map<String, Object> board() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.board(AuthContext.tenantId()));
    }

    @GetMapping("/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.summary(AuthContext.tenantId()));
    }

    @PostMapping("/merge")
    public Map<String, Object> merge(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.merge(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @PostMapping("/tag-articles")
    public Map<String, Object> tagArticles(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return wrap(service.tagArticles(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject()));
    }

    @GetMapping("/export")
    public Map<String, Object> export(@org.springframework.web.bind.annotation.RequestParam(required = false) String format) {
        AuthContext.requireAtLeast(Role.VIEWER);
        if (format != null && "defectdojo".equalsIgnoreCase(format.trim())) {
            return wrap(service.exportDefectDojo(AuthContext.tenantId()));
        }
        return wrap(service.export(AuthContext.tenantId()));
    }

    @GetMapping("/excerpt")
    public Map<String, Object> excerpt() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.excerpt(AuthContext.tenantId()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sarifMerge", data);
        return out;
    }
}
