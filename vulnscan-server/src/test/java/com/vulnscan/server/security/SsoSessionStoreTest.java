package com.vulnscan.server.security;

import com.vulnscan.core.domain.Role;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SsoSessionStoreTest {

    @Test
    void issueAndResolve() {
        SsoSessionStore store = new SsoSessionStore();
        String token = store.issue("analyst@vulnscan.local", Role.ANALYST, 60);
        assertTrue(token.startsWith("sso_"));
        var session = store.resolve(token);
        assertTrue(session.isPresent());
        assertEquals("analyst@vulnscan.local", session.get().subject());
        assertEquals(Role.ANALYST, session.get().role());
    }

    @Test
    void unknownTokenEmpty() {
        assertTrue(new SsoSessionStore().resolve("sso_missing").isEmpty());
    }
}
