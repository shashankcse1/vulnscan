package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.sbom.BomUploadService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Wave 32 — OSS ops leadership: Dependency-Track BOM upload + project list cues.
 */
@RestController
@RequestMapping("/api/v1")
public class OssOpsController {

    private final BomUploadService bomUploadService;

    public OssOpsController(BomUploadService bomUploadService) {
        this.bomUploadService = bomUploadService;
    }

    /**
     * Dependency-Track-compatible BOM upload.
     * Body JSON: {@code projectName}, {@code projectVersion}, {@code bom} (base64 or raw JSON),
     * optional {@code autoCreate} (default true), {@code reeval} (default true).
     */
    @PutMapping("/bom")
    public Map<String, Object> putBom(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return bomUploadService.upload(body, AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping("/bom")
    public Map<String, Object> postBom(@RequestBody Map<String, Object> body) {
        return putBom(body);
    }

    /** DT-style project inventory (Applications + version). */
    @GetMapping("/project")
    public Map<String, Object> projects() {
        AuthContext.requireAtLeast(Role.VIEWER);
        List<Map<String, Object>> projects = bomUploadService.listProjects(AuthContext.tenantId());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("projects", projects);
        out.put("count", projects.size());
        out.put("cue", "Dependency-Track project list lite — Applications with version");
        return out;
    }
}
