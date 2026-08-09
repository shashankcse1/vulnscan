package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.enhancement.EnhancementBacklogCatalogService;
import com.vulnscan.engine.enhancement.EnhancementBacklogEvidenceBoardService;
import com.vulnscan.engine.enhancement.EnhancementBatchEnhanceAllService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** Waves 518–531 / 1303 — Enhancement backlog catalog + batch enhance-all. */
@RestController
public class EnhancementBacklogPhase13Controller {

    private final EnhancementBacklogCatalogService catalogService;
    private final EnhancementBacklogEvidenceBoardService boardService;
    private final EnhancementBatchEnhanceAllService enhanceAllService;

    public EnhancementBacklogPhase13Controller(EnhancementBacklogCatalogService catalogService,
                                               EnhancementBacklogEvidenceBoardService boardService,
                                               EnhancementBatchEnhanceAllService enhanceAllService) {
        this.catalogService = catalogService;
        this.boardService = boardService;
        this.enhanceAllService = enhanceAllService;
    }

    @PostMapping("/api/v1/enhancements/catalog/sync")
    public Map<String, Object> sync(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enhancementCatalogSync", catalogService.sync(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/enhancements/evaluate")
    public Map<String, Object> evaluateOne(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enhancementEvaluate", catalogService.evaluateOne(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/enhancements/evaluate-range")
    public Map<String, Object> evaluateRange(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enhancementEvaluateRange", catalogService.evaluateRange(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/enhancements/domains/rollup")
    public Map<String, Object> domains(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enhancementDomainRollup", catalogService.domainRollup(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/enhancements/priority/board")
    public Map<String, Object> priority(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enhancementPriorityBoard", catalogService.priorityBoard(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/enhancements/progress")
    public Map<String, Object> progress(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enhancementProgress", catalogService.progress(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/enhancements/batch/activate")
    public Map<String, Object> activate(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enhancementBatchActivate", catalogService.activateBatch(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/enhancements/gaps/export")
    public Map<String, Object> gaps(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enhancementGapsExport", catalogService.honestGapsExport(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/enhancements/demo/meta")
    public Map<String, Object> demoMeta(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enhancementDemoMeta", catalogService.demoMeta(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/enhancements/ci/dimension")
    public Map<String, Object> ci(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enhancementCiDimension", catalogService.ciDimension(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/ops/enhancements/board")
    public Map<String, Object> board(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enhancementBacklogBoard", boardService.board(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    /** Wave 1303 — batch-enhance all niche cues (default batchSize 100, dryRun true). */
    @PostMapping("/api/v1/enhancements/batch/enhance-all")
    public Map<String, Object> enhanceAll(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enhancementBatchEnhanceAll", enhanceAllService.enhanceAll(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }

    @PostMapping("/api/v1/enhancements/batch/status")
    public Map<String, Object> batchStatus(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.VIEWER);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enhancementBatchStatus", enhanceAllService.status(
                body == null ? Map.of() : body, AuthContext.tenantId(), AuthContext.subject()));
        return out;
    }
}
