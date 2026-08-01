package com.vulnscan.engine.webhook;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

class WebhookServiceSignTest {

    @Test
    void hmacIsDeterministicAndBodySensitive() {
        String a = WebhookService.sign("s3cret", "1700000000", "{\"event\":\"webhook.test\"}");
        String b = WebhookService.sign("s3cret", "1700000000", "{\"event\":\"webhook.test\"}");
        String c = WebhookService.sign("s3cret", "1700000000", "{\"event\":\"other\"}");
        assertEquals(a, b);
        assertNotEquals(a, c);
        assertEquals(64, a.length());
    }
}
