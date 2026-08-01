package com.vulnscan.server.api;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.server.ResponseStatusException;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ApiExceptionHandlerTest {

    private final ApiExceptionHandler handler = new ApiExceptionHandler();

    @Test
    void responseStatusExceptionHonorsItsOwnStatusAndReason() {
        ResponseEntity<Map<String, String>> r = handler.responseStatus(
                new ResponseStatusException(HttpStatus.BAD_REQUEST, "status must be OPEN|FIXED|ACCEPTED|FALSE_POSITIVE"));
        assertEquals(HttpStatus.BAD_REQUEST, r.getStatusCode());
        assertEquals("status must be OPEN|FIXED|ACCEPTED|FALSE_POSITIVE", r.getBody().get("error"));
    }

    @Test
    void responseStatusExceptionWithoutReasonFallsBackToStatusText() {
        ResponseEntity<Map<String, String>> r = handler.responseStatus(
                new ResponseStatusException(HttpStatus.NOT_FOUND));
        assertEquals(HttpStatus.NOT_FOUND, r.getStatusCode());
    }

    @Test
    void edrActionsDisabledMapsToBadRequest() {
        ResponseEntity<Map<String, String>> r = handler.illegalState(
                new IllegalStateException("EDR actions disabled (VULNSCAN_EDR_ACTIONS=false)"));
        assertEquals(HttpStatus.BAD_REQUEST, r.getStatusCode());
        assertEquals("EDR actions disabled (VULNSCAN_EDR_ACTIONS=false)", r.getBody().get("error"));
    }

    @Test
    void otherIllegalStateMapsToInternalError() {
        ResponseEntity<Map<String, String>> r = handler.illegalState(
                new IllegalStateException("SAML ACS disabled"));
        assertEquals(HttpStatus.INTERNAL_SERVER_ERROR, r.getStatusCode());
    }

    @Test
    void illegalArgumentMapsToBadRequest() {
        ResponseEntity<Map<String, String>> r = handler.badRequest(
                new IllegalArgumentException("RTR limited to exact templates"));
        assertEquals(HttpStatus.BAD_REQUEST, r.getStatusCode());
        assertEquals("RTR limited to exact templates", r.getBody().get("error"));
    }

    @Test
    void securityMapsToForbidden() {
        ResponseEntity<Map<String, String>> r = handler.security(new SecurityException("denied"));
        assertEquals(HttpStatus.FORBIDDEN, r.getStatusCode());
    }
}
