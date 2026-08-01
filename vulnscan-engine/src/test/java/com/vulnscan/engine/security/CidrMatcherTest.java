package com.vulnscan.engine.security;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CidrMatcherTest {

    @Test
    void matchesCidrAndExact() {
        assertTrue(CidrMatcher.isAllowed("10.1.2.3", List.of("10.0.0.0/8")));
        assertTrue(CidrMatcher.isAllowed("192.168.1.9", List.of("192.168.0.0/16")));
        assertTrue(CidrMatcher.isAllowed("127.0.0.1", List.of("127.0.0.1")));
        assertFalse(CidrMatcher.isAllowed("8.8.8.8", List.of("10.0.0.0/8")));
        assertTrue(CidrMatcher.isAllowed("1.2.3.4", List.of())); // empty = allow all
    }
}
