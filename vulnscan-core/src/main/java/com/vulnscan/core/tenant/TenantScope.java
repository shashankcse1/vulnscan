package com.vulnscan.core.tenant;

import java.util.UUID;
import java.util.function.Supplier;

/**
 * Soft/hard tenancy helpers. Cloud assets always store a non-null tenant key:
 * {@link #UNSCOPED} for global/single-tenant VPC ops.
 * <p>
 * {@link #call}/{@link #current} provide a ThreadLocal write/read scope for CNAPP
 * jobs (agentless bind/upsert) so deep call stacks inherit the scan tenant.
 */
public final class TenantScope {

    /** Sentinel for unscoped (null AuthContext tenant) cloud asset rows. */
    public static final UUID UNSCOPED = UUID.fromString("00000000-0000-0000-0000-000000000000");

    private static final ThreadLocal<UUID> CURRENT = new ThreadLocal<>();

    private TenantScope() {}

    public static UUID normalize(UUID tenantId) {
        return tenantId == null ? UNSCOPED : tenantId;
    }

    public static boolean isUnscoped(UUID tenantId) {
        return tenantId == null || UNSCOPED.equals(tenantId);
    }

    /** True when the row is visible under the request tenant scope. */
    public static boolean visible(UUID rowTenantId, UUID requestTenantId) {
        if (requestTenantId == null) return true; // unscoped ops see all
        if (rowTenantId == null) return false;
        return requestTenantId.equals(rowTenantId);
    }

    /** Active CNAPP job tenant, or null when unscoped. */
    public static UUID current() {
        return CURRENT.get();
    }

    /** Tenant key for asset upserts (never null). */
    public static UUID writeKey() {
        return normalize(CURRENT.get());
    }

    public static <T> T call(UUID tenantId, Supplier<T> action) {
        UUID prev = CURRENT.get();
        try {
            if (tenantId == null) {
                CURRENT.remove();
            } else {
                CURRENT.set(tenantId);
            }
            return action.get();
        } finally {
            if (prev == null) {
                CURRENT.remove();
            } else {
                CURRENT.set(prev);
            }
        }
    }

    public static void run(UUID tenantId, Runnable action) {
        call(tenantId, () -> {
            action.run();
            return null;
        });
    }
}
