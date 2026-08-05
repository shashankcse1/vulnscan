package com.vulnscan.engine.tenant;

import java.util.UUID;

/**
 * Wave 196 — request-scoped tenant, mirrored from the server auth filter so engine services
 * can fail closed without depending on the server module's {@code AuthContext}.
 */
public final class TenantContextHolder {

    private static final ThreadLocal<UUID> CURRENT = new ThreadLocal<>();

    private TenantContextHolder() {}

    public static void set(UUID tenantId) {
        if (tenantId == null) {
            CURRENT.remove();
        } else {
            CURRENT.set(tenantId);
        }
    }

    public static void clear() {
        CURRENT.remove();
    }

    /** Request tenant, or null for unscoped control-plane/ops calls. */
    public static UUID current() {
        return CURRENT.get();
    }
}
