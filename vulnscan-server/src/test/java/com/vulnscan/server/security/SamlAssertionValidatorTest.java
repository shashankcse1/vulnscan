package com.vulnscan.server.security;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

class SamlAssertionValidatorTest {

    @Test
    void rejectsExpiredAssertion() {
        String xml = "<Conditions NotOnOrAfter=\""
                + Instant.now().minus(1, ChronoUnit.HOURS) + "\"/>";
        assertThrows(IllegalArgumentException.class,
                () -> SamlAssertionValidator.validateConditions(xml, null, null));
    }

    @Test
    void acceptsFutureNotOnOrAfterAndMatchingAudience() {
        String xml = "<Conditions NotOnOrAfter=\""
                + Instant.now().plus(1, ChronoUnit.HOURS) + "\"/>"
                + "<Audience>urn:vulnscan:sp</Audience>"
                + " Recipient=\"http://localhost:8080/api/v1/auth/saml/acs\" ";
        assertDoesNotThrow(() -> SamlAssertionValidator.validateConditions(
                xml, "urn:vulnscan:sp", "http://localhost:8080/api/v1/auth/saml/acs"));
    }

    @Test
    void rejectsAudienceMismatch() {
        String xml = "<Audience>urn:other</Audience>";
        assertThrows(IllegalArgumentException.class,
                () -> SamlAssertionValidator.validateConditions(xml, "urn:vulnscan:sp", null));
    }
}
