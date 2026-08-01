package com.vulnscan.engine.tenant;

import com.vulnscan.core.tenant.TenantScope;
import org.junit.jupiter.api.Test;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TenantScopeTest {

    @Test
    void normalizeAndVisibility() {
        UUID t = UUID.randomUUID();
        assertEquals(TenantScope.UNSCOPED, TenantScope.normalize(null));
        assertEquals(t, TenantScope.normalize(t));
        assertTrue(TenantScope.visible(t, null));
        assertTrue(TenantScope.visible(t, t));
        assertFalse(TenantScope.visible(t, UUID.randomUUID()));
        assertFalse(TenantScope.visible(null, t));
    }

    @Test
    void callSetsThreadLocalWriteKey() {
        UUID t = UUID.randomUUID();
        assertEquals(null, TenantScope.current());
        UUID seen = TenantScope.call(t, () -> {
            assertEquals(t, TenantScope.current());
            assertEquals(t, TenantScope.writeKey());
            return TenantScope.current();
        });
        assertEquals(t, seen);
        assertEquals(null, TenantScope.current());
        assertEquals(TenantScope.UNSCOPED, TenantScope.writeKey());
    }
}
