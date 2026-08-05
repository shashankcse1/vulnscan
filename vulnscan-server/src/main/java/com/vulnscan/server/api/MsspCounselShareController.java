package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.mssp.MsspCounselShareService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/** Wave 320 — MSSP counsel share (gap-brief + SARIF excerpt). */
@RestController
@RequestMapping("/api/v1/mssp/portal")
public class MsspCounselShareController {

    private final MsspCounselShareService service;

    public MsspCounselShareController(MsspCounselShareService service) {
        this.service = service;
    }

    @PostMapping("/customers/{id}/counsel-share")
    public Map<String, Object> share(@PathVariable("id") UUID id,
                                     @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return wrap(service.share(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject()));
        } catch (IllegalArgumentException e) {
            String msg = e.getMessage() == null ? "bad request" : e.getMessage();
            HttpStatus st = msg.toLowerCase().contains("not found") ? HttpStatus.NOT_FOUND : HttpStatus.BAD_REQUEST;
            throw new ResponseStatusException(st, msg);
        }
    }

    @GetMapping("/counsel-share/latest")
    public Map<String, Object> latest() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.latest(AuthContext.tenantId()));
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("msspCounselShare", data);
        return out;
    }
}
