package com.vulnscan.engine.billing;

import com.vulnscan.core.repository.InvoiceRepository;
import com.vulnscan.core.repository.TenantRepository;
import com.vulnscan.engine.audit.AuditService;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

class BillingServiceSignatureTest {

    @Test
    void acceptsValidStripeSignature() throws Exception {
        byte[] key = "testsecretkeybytes12".getBytes(StandardCharsets.UTF_8);
        String whsec = "whsec_" + Base64.getEncoder().encodeToString(key);
        String payload = "{\"type\":\"ping\"}";
        String t = String.valueOf(Instant.now().getEpochSecond());
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        String v1 = HexFormat.of().formatHex(mac.doFinal((t + "." + payload).getBytes(StandardCharsets.UTF_8)));
        String header = "t=" + t + ",v1=" + v1;
        assertDoesNotThrow(() -> BillingService.verifyStripeSignature(payload, header, whsec));
    }

    @Test
    void rejectsMissingOrBadSignature() {
        String whsec = "whsec_" + Base64.getEncoder().encodeToString("x".repeat(16).getBytes(StandardCharsets.UTF_8));
        assertThrows(IllegalArgumentException.class,
                () -> BillingService.verifyStripeSignature("{}", null, whsec));
        assertThrows(IllegalArgumentException.class,
                () -> BillingService.verifyStripeSignature("{}", "t=1,v1=deadbeef", whsec));
    }

    /**
     * Fail-closed: when {@code prod} is the active Spring profile and STRIPE_WEBHOOK_SECRET is
     * unset, {@link BillingService#handleWebhook} must refuse to process the webhook rather than
     * silently trusting an unsigned payload to flip billing status. Skipped (not failed) if the
     * sandbox/CI happens to have STRIPE_WEBHOOK_SECRET set, since that changes the code path
     * under test entirely.
     */
    @Test
    void webhookFailsClosedInProdWhenSecretUnset() {
        Assumptions.assumeTrue(System.getenv("STRIPE_WEBHOOK_SECRET") == null
                        || System.getenv("STRIPE_WEBHOOK_SECRET").isBlank(),
                "STRIPE_WEBHOOK_SECRET is set in this environment; fail-closed path not exercised");
        String prevProp = System.getProperty("spring.profiles.active");
        try {
            System.setProperty("spring.profiles.active", "prod");
            assertTrue(BillingService.prodProfileActive());
            BillingService service = new BillingService(
                    mock(TenantRepository.class), mock(InvoiceRepository.class), mock(AuditService.class));
            IllegalStateException ex = assertThrows(IllegalStateException.class,
                    () -> service.handleWebhook("{\"type\":\"checkout.session.completed\"}", null));
            assertTrue(ex.getMessage().contains("STRIPE_WEBHOOK_SECRET"));
        } finally {
            if (prevProp != null) System.setProperty("spring.profiles.active", prevProp);
            else System.clearProperty("spring.profiles.active");
        }
    }

    /** Outside prod, an unsigned webhook (no secret configured) is processed rather than rejected. */
    @Test
    void webhookProcessesUnsignedOutsideProdWhenSecretUnset() {
        Assumptions.assumeTrue(System.getenv("STRIPE_WEBHOOK_SECRET") == null
                        || System.getenv("STRIPE_WEBHOOK_SECRET").isBlank(),
                "STRIPE_WEBHOOK_SECRET is set in this environment");
        String prevProp = System.getProperty("spring.profiles.active");
        try {
            System.clearProperty("spring.profiles.active");
            assertTrue(!BillingService.prodProfileActive());
            BillingService service = new BillingService(
                    mock(TenantRepository.class), mock(InvoiceRepository.class), mock(AuditService.class));
            assertDoesNotThrow(() -> service.handleWebhook("{\"type\":\"ping\"}", null));
        } finally {
            if (prevProp != null) System.setProperty("spring.profiles.active", prevProp);
            else System.clearProperty("spring.profiles.active");
        }
    }
}
