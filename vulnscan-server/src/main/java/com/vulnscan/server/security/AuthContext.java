package com.vulnscan.server.security;

import com.vulnscan.core.domain.Role;

import java.util.UUID;

public final class AuthContext {
    private static final ThreadLocal<Holder> CTX = new ThreadLocal<>();

    private AuthContext() {}

    public static void set(String subject, Role role, UUID tenantId) {
        CTX.set(new Holder(subject, role, tenantId));
    }

    public static void clear() {
        CTX.remove();
    }

    public static String subject() {
        Holder h = CTX.get();
        return h == null ? "anonymous" : h.subject;
    }

    public static Role role() {
        Holder h = CTX.get();
        return h == null ? Role.VIEWER : h.role;
    }

    public static UUID tenantId() {
        Holder h = CTX.get();
        return h == null ? null : h.tenantId;
    }

    public static void requireAtLeast(Role minimum) {
        if (role().ordinal() < minimum.ordinal()) {
            throw new SecurityException("Requires role " + minimum + " or higher");
        }
    }

    private record Holder(String subject, Role role, UUID tenantId) {}
}
