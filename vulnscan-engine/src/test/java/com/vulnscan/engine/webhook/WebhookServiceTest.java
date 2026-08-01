package com.vulnscan.engine.webhook;

import com.vulnscan.engine.config.VulnScanProperties;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WebhookServiceTest {

    @Test
    void testReportsNotConfiguredWithoutUrl() {
        VulnScanProperties props = new VulnScanProperties();
        WebhookService svc = new WebhookService(props);
        Map<String, Object> result = svc.test();
        assertFalse((Boolean) result.get("configured"));
        assertFalse((Boolean) result.get("delivered"));
        assertTrue(String.valueOf(result.get("error")).contains("not set"));
    }

    @Test
    void statusListsProgramEvents() {
        Map<String, Object> status = new WebhookService(new VulnScanProperties()).status();
        @SuppressWarnings("unchecked")
        java.util.List<String> events = (java.util.List<String>) status.get("events");
        assertTrue(events.contains("sla.breached"));
        assertTrue(events.contains("finding.accepted"));
        assertTrue(events.contains("webhook.test"));
    }
}
