package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.remediation.LocalLlmFixAssistService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/** Wave 129 — Local-LLM fix assist (Ollama) lite. */
@RestController
@RequestMapping("/api/v1/remediation/llm")
public class LocalLlmFixAssistController {

    private final LocalLlmFixAssistService assist;

    public LocalLlmFixAssistController(LocalLlmFixAssistService assist) {
        this.assist = assist;
    }

    @GetMapping("/status")
    public Map<String, Object> status() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return assist.status();
    }

    @GetMapping("/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return assist.summary(AuthContext.tenantId());
    }

    @PostMapping("/suggest")
    public Map<String, Object> suggest(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return assist.suggest(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/suggest/batch")
    public Map<String, Object> suggestBatch(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return assist.suggestBatch(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/apply")
    public Map<String, Object> apply(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return assist.apply(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @GetMapping("/runs")
    public Map<String, Object> runs(@RequestParam(defaultValue = "20") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return assist.recentRuns(AuthContext.tenantId(), limit);
    }

    @GetMapping("/cache/lookup")
    public Map<String, Object> cacheLookup(@RequestParam(required = false) String fingerprint,
                                           @RequestParam(required = false) String cve,
                                           @RequestParam(name = "package", required = false) String packageName) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return assist.cacheLookup(AuthContext.tenantId(), fingerprint, cve, packageName);
    }
}
