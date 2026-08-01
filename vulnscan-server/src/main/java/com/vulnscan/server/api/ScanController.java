package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.engine.service.ScanService;
import com.vulnscan.engine.tenant.TenantService;
import com.vulnscan.server.dto.CreateScanRequest;
import com.vulnscan.server.dto.FindingResponse;
import com.vulnscan.server.dto.ScanResponse;
import com.vulnscan.server.security.AuthContext;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/scans")
public class ScanController {

    private final ScanService scanService;
    private final TenantService tenantService;

    public ScanController(ScanService scanService, TenantService tenantService) {
        this.scanService = scanService;
        this.tenantService = tenantService;
    }

    @PostMapping
    public ResponseEntity<ScanResponse> create(@Valid @RequestBody CreateScanRequest request) {
        AuthContext.requireAtLeast(Role.ANALYST);
        UUID tenantId = AuthContext.tenantId();
        try {
            if (tenantId != null) {
                tenantService.recordScan(tenantId, request.getTargetType() + " " + request.getTarget());
            }
        } catch (IllegalStateException e) {
            if (e.getMessage() != null && e.getMessage().startsWith("QUOTA_EXCEEDED")) {
                return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).build();
            }
            throw e;
        }
        if (request.isWait()) {
            ScanJobEntity job = scanService.createAndRun(
                    request.getTargetType(), request.getTarget(), request.getOptions(), tenantId);
            return ResponseEntity.ok(ScanResponse.from(job));
        }
        ScanJobEntity job = scanService.createScan(
                request.getTargetType(), request.getTarget(), request.getOptions(), tenantId);
        scanService.executeAsync(job.getId());
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(ScanResponse.from(job));
    }

    private static final int DEFAULT_PAGE_SIZE = 50;

    /**
     * Paginated scan list. Backward compatible by default: still returns a bare JSON array
     * (now sliced to {@code page}/{@code size}, size defaults to 50) with the unsliced total
     * exposed via the {@code X-Total-Count} header so existing UI/CLI callers keep working
     * unmodified. Pass {@code envelope=true} to instead get
     * {@code {items,total,hasMore,page,limit}} in the body.
     */
    @GetMapping
    public ResponseEntity<?> list(@RequestParam(required = false) String status,
                                  @RequestParam(required = false) String targetType,
                                  @RequestParam(defaultValue = "false") boolean includeDeleted,
                                  @RequestParam(defaultValue = "0") int page,
                                  @RequestParam(required = false) Integer size,
                                  @RequestParam(required = false) Integer limit,
                                  @RequestParam(required = false) Integer offset,
                                  @RequestParam(defaultValue = "false") boolean envelope) {
        AuthContext.requireAtLeast(Role.VIEWER);
        UUID tenantId = AuthContext.tenantId();
        List<ScanJobEntity> jobs = tenantId == null
                ? scanService.list(status, targetType, includeDeleted)
                : scanService.listForTenant(tenantId, status, targetType, includeDeleted);
        List<ScanResponse> all = jobs.stream().map(ScanResponse::from).toList();

        int pageSize = size != null ? size : (limit != null ? limit : DEFAULT_PAGE_SIZE);
        if (pageSize <= 0) pageSize = DEFAULT_PAGE_SIZE;
        int pageIndex = Math.max(page, 0);
        int from = offset != null ? Math.max(0, offset) : Math.min(pageIndex * pageSize, all.size());
        int to = Math.min(from + pageSize, all.size());
        List<ScanResponse> slice = from >= all.size() ? List.of() : all.subList(from, to);

        if (envelope) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("items", slice);
            body.put("total", all.size());
            body.put("hasMore", to < all.size());
            body.put("page", pageIndex);
            body.put("limit", pageSize);
            return ResponseEntity.ok().header("X-Total-Count", String.valueOf(all.size())).body(body);
        }
        return ResponseEntity.ok().header("X-Total-Count", String.valueOf(all.size())).body(slice);
    }

    @GetMapping("/{id}")
    public ResponseEntity<ScanResponse> get(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return scanService.get(id)
                .filter(j -> scanService.visibleToTenant(j, AuthContext.tenantId()))
                .map(ScanResponse::from)
                .map(ResponseEntity::ok)
                .orElse(ResponseEntity.notFound().build());
    }

    @GetMapping("/{id}/findings")
    public ResponseEntity<List<FindingResponse>> findings(@PathVariable UUID id,
                                                          @RequestParam(required = false) String severity,
                                                          @RequestParam(required = false) String category,
                                                          @RequestParam(defaultValue = "0") int page,
                                                          @RequestParam(defaultValue = "100") int size) {
        AuthContext.requireAtLeast(Role.VIEWER);
        var job = scanService.get(id).filter(j -> scanService.visibleToTenant(j, AuthContext.tenantId()));
        if (job.isEmpty()) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(scanService.findings(id, severity, category, page, size).stream()
                .map(FindingResponse::from).toList());
    }

    /**
     * Soft-cancel: PENDING/QUEUED/RUNNING scans become CANCELLED; already-terminal scans are
     * also marked CANCELLED (soft-delete) but remain retrievable via GET.
     */
    @DeleteMapping("/{id}")
    public ResponseEntity<ScanResponse> cancel(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ANALYST);
        var job = scanService.get(id).filter(j -> scanService.visibleToTenant(j, AuthContext.tenantId()));
        if (job.isEmpty()) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(ScanResponse.from(scanService.cancel(id)));
    }
}
