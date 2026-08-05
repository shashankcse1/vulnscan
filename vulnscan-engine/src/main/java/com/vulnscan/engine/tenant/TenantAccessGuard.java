package com.vulnscan.engine.tenant;

import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.function.Function;

/**
 * Wave 196 — hard tenant isolation guard for EU / MSSP / evidence-capsule paths.
 * <p>
 * Soft-tenant behaviour is preserved for unscoped ops callers (no {@code X-Tenant-Id}, ADMIN
 * env api-key): those see every row, which is how single-tenant VPC deployments are operated.
 * Once a request carries a tenant, every resource read must belong to that tenant or the guard
 * throws {@link SecurityException} (mapped to HTTP 403 by {@code ApiExceptionHandler}).
 */
@Component
public class TenantAccessGuard {

    /** Request tenant, or null when the caller is unscoped ops. */
    public UUID currentTenant() {
        return TenantContextHolder.current();
    }

    /**
     * Assert the request tenant is {@code expected}. Unscoped ops callers pass through;
     * a scoped caller asking for another tenant's scope is denied.
     */
    public void requireTenant(UUID expected) {
        UUID current = currentTenant();
        if (current == null) {
            return;
        }
        if (expected == null || !current.equals(expected)) {
            throw new SecurityException("Tenant scope mismatch: request is bound to tenant " + current);
        }
    }

    /** Assert a loaded resource belongs to the request tenant. */
    public void assertSameTenant(UUID resourceTenantId) {
        assertSameTenant(currentTenant(), resourceTenantId);
    }

    /**
     * Assert a loaded resource belongs to {@code expectedTenantId}. Services that already receive
     * the caller tenant explicitly use this overload so the check does not depend on the ThreadLocal.
     */
    public void assertSameTenant(UUID expectedTenantId, UUID resourceTenantId) {
        UUID expected = expectedTenantId == null ? currentTenant() : expectedTenantId;
        if (expected == null) {
            return;
        }
        if (!expected.equals(resourceTenantId)) {
            throw new SecurityException("Cross-tenant access denied for tenant " + expected);
        }
    }

    /**
     * MSSP portal reads compose other tenants' data, so they must never run unscoped by accident:
     * when {@code msspContext} is set the caller has to carry a tenant.
     */
    public void failClosedForMssp(boolean msspContext) {
        failClosedForMssp(msspContext, currentTenant());
    }

    public void failClosedForMssp(boolean msspContext, UUID tenantId) {
        if (msspContext && tenantId == null && currentTenant() == null) {
            throw new SecurityException("MSSP portal requires a tenant scope (X-Tenant-Id)");
        }
    }

    /** True when a row is readable under the given request tenant. */
    public boolean visible(UUID rowTenantId, UUID requestTenantId) {
        return TenantScope.visible(rowTenantId, requestTenantId);
    }

    /** Drop rows that do not belong to the request tenant. */
    public <T> List<T> filter(List<T> rows, Function<T, UUID> tenantOf, UUID requestTenantId) {
        if (requestTenantId == null) {
            return rows;
        }
        List<T> out = new ArrayList<>();
        for (T row : rows) {
            if (requestTenantId.equals(tenantOf.apply(row))) {
                out.add(row);
            }
        }
        return out;
    }
}
