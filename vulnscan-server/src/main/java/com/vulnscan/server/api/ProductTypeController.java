package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.engagement.ProductTypeService;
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
 * Wave 84 — DefectDojo Product Type → Product → Engagement hierarchy lite.
 */
@RestController
@RequestMapping("/api/v1/product-types")
public class ProductTypeController {

    private final ProductTypeService productTypeService;

    public ProductTypeController(ProductTypeService productTypeService) {
        this.productTypeService = productTypeService;
    }

    @GetMapping
    public Map<String, Object> list(@RequestParam(required = false) String q,
                                    @RequestParam(required = false) Boolean active,
                                    @RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return productTypeService.list(AuthContext.tenantId(), q, active, limit);
    }

    @GetMapping("/summary")
    public Map<String, Object> summary() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return productTypeService.summary(AuthContext.tenantId());
    }

    @GetMapping("/hierarchy")
    public Map<String, Object> hierarchy(@RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return productTypeService.hierarchy(AuthContext.tenantId(), limit);
    }

    @PostMapping("/seed")
    public Map<String, Object> seed(@RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return productTypeService.seed(body == null ? Map.of() : body,
                AuthContext.tenantId(), AuthContext.subject());
    }

    @PostMapping
    public Map<String, Object> create(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return productTypeService.create(body, AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/{id}")
    public Map<String, Object> get(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return productTypeService.get(id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @PutMapping("/{id}")
    public Map<String, Object> update(@PathVariable("id") UUID id,
                                      @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return productTypeService.update(id, body == null ? Map.of() : body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/{id}/products")
    public Map<String, Object> products(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return productTypeService.listProducts(id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @GetMapping("/{id}/tree")
    public Map<String, Object> tree(@PathVariable("id") UUID id) {
        AuthContext.requireAtLeast(Role.VIEWER);
        try {
            return productTypeService.tree(id);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @PostMapping("/{id}/bind-products")
    public Map<String, Object> bindProducts(@PathVariable("id") UUID id,
                                            @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return productTypeService.bindProducts(id, body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @PostMapping("/{id}/unbind-product")
    public Map<String, Object> unbindProduct(@PathVariable("id") UUID id,
                                             @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        try {
            return productTypeService.unbindProduct(id, body,
                    AuthContext.tenantId(), AuthContext.subject());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }
}
