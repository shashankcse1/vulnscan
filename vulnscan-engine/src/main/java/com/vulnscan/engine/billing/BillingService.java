package com.vulnscan.engine.billing;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.InvoiceEntity;
import com.vulnscan.core.entity.TenantEntity;
import com.vulnscan.core.repository.InvoiceRepository;
import com.vulnscan.core.repository.TenantRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * SaaS billing via Stripe (Checkout + webhooks) with local invoice records.
 */
@Service
public class BillingService {

    private final TenantRepository tenantRepository;
    private final InvoiceRepository invoiceRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    public BillingService(TenantRepository tenantRepository,
                          InvoiceRepository invoiceRepository,
                          AuditService auditService) {
        this.tenantRepository = tenantRepository;
        this.invoiceRepository = invoiceRepository;
        this.auditService = auditService;
    }

    public boolean stripeConfigured() {
        return !secretKey().isBlank();
    }

    @Transactional
    public Map<String, Object> createCheckoutSession(UUID tenantId, String priceId, String successUrl, String cancelUrl) {
        TenantEntity t = tenantRepository.findById(tenantId)
                .orElseThrow(() -> new IllegalArgumentException("Tenant not found"));
        if (!stripeConfigured()) {
            // Offline / demo invoice without Stripe
            InvoiceEntity inv = createLocalInvoice(t, 9900, "usd", "pending");
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("mode", "local");
            m.put("invoiceId", inv.getId().toString());
            m.put("amountCents", inv.getAmountCents());
            m.put("status", inv.getStatus());
            m.put("message", "STRIPE_SECRET_KEY unset — created local invoice; set Stripe for live checkout");
            return m;
        }
        try {
            ensureCustomer(t);
            String price = priceId == null || priceId.isBlank()
                    ? System.getenv().getOrDefault("STRIPE_PRICE_ID", "")
                    : priceId;
            if (price.isBlank()) {
                throw new IllegalArgumentException("priceId or STRIPE_PRICE_ID required");
            }
            String form = "mode=subscription"
                    + "&customer=" + enc(t.getStripeCustomerId())
                    + "&line_items[0][price]=" + enc(price)
                    + "&line_items[0][quantity]=1"
                    + "&success_url=" + enc(successUrl == null ? "http://localhost:8080/dashboard?paid=1" : successUrl)
                    + "&cancel_url=" + enc(cancelUrl == null ? "http://localhost:8080/dashboard?canceled=1" : cancelUrl)
                    + "&client_reference_id=" + enc(tenantId.toString())
                    + "&metadata[tenantId]=" + enc(tenantId.toString());
            JsonNode session = stripePost("/v1/checkout/sessions", form);
            t.setBillingStatus("checkout_open");
            tenantRepository.save(t);
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("mode", "stripe");
            m.put("sessionId", session.path("id").asText());
            m.put("url", session.path("url").asText());
            return m;
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Stripe checkout failed: " + e.getMessage(), e);
        }
    }

    @Transactional
    public Map<String, Object> handleWebhook(String payload, String signatureHeader) {
        String whsec = System.getenv().getOrDefault("STRIPE_WEBHOOK_SECRET", "");
        if (whsec.isBlank() && prodProfileActive()) {
            // Fail closed in prod: an unsigned webhook cannot be trusted to flip billing status.
            throw new IllegalStateException(
                    "Refusing to process Stripe webhook in prod: STRIPE_WEBHOOK_SECRET is unset");
        }
        if (!whsec.isBlank()) {
            verifyStripeSignature(payload, signatureHeader, whsec);
        }
        try {
            JsonNode event = mapper.readTree(payload);
            String type = event.path("type").asText();
            JsonNode obj = event.path("data").path("object");
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("type", type);
            if ("checkout.session.completed".equals(type)) {
                String tenantId = obj.path("client_reference_id").asText(
                        obj.path("metadata").path("tenantId").asText(""));
                if (!tenantId.isBlank()) {
                    UUID tid = UUID.fromString(tenantId);
                    TenantEntity t = tenantRepository.findById(tid).orElse(null);
                    if (t != null) {
                        t.setBillingStatus("active");
                        t.setStripeSubscriptionId(obj.path("subscription").asText(t.getStripeSubscriptionId()));
                        int quota = Integer.parseInt(System.getenv().getOrDefault("VULNSCAN_PAID_SCAN_QUOTA", "10000"));
                        t.setScanQuota(quota);
                        tenantRepository.save(t);
                        InvoiceEntity inv = createLocalInvoice(t,
                                obj.path("amount_total").asLong(0),
                                obj.path("currency").asText("usd"),
                                "paid");
                        inv.setStripeInvoiceId(obj.path("invoice").asText(null));
                        invoiceRepository.save(inv);
                        result.put("tenantId", tid.toString());
                        result.put("billingStatus", "active");
                        result.put("scanQuota", quota);
                        auditService.record("BILLING_CHECKOUT_COMPLETED", "stripe", "Tenant", tid.toString(), "active");
                    }
                }
            } else if ("invoice.paid".equals(type)) {
                String customer = obj.path("customer").asText();
                tenantRepository.findAll().stream()
                        .filter(t -> customer.equals(t.getStripeCustomerId()))
                        .findFirst()
                        .ifPresent(t -> {
                            InvoiceEntity inv = createLocalInvoice(t,
                                    obj.path("amount_paid").asLong(0),
                                    obj.path("currency").asText("usd"),
                                    "paid");
                            inv.setStripeInvoiceId(obj.path("id").asText());
                            inv.setHostedInvoiceUrl(obj.path("hosted_invoice_url").asText(null));
                            invoiceRepository.save(inv);
                            t.setBillingStatus("active");
                            tenantRepository.save(t);
                        });
            } else if ("customer.subscription.deleted".equals(type)) {
                String customer = obj.path("customer").asText();
                tenantRepository.findAll().stream()
                        .filter(t -> customer.equals(t.getStripeCustomerId()))
                        .findFirst()
                        .ifPresent(t -> {
                            t.setBillingStatus("canceled");
                            t.setScanQuota(Integer.parseInt(System.getenv().getOrDefault("VULNSCAN_FREE_SCAN_QUOTA", "100")));
                            tenantRepository.save(t);
                        });
            }
            result.put("ok", true);
            return result;
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Webhook parse failed: " + e.getMessage(), e);
        }
    }

    public List<InvoiceEntity> invoices(UUID tenantId) {
        return invoiceRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private void ensureCustomer(TenantEntity t) throws Exception {
        if (t.getStripeCustomerId() != null && !t.getStripeCustomerId().isBlank()) return;
        String form = "name=" + enc(t.getName())
                + "&metadata[tenantId]=" + enc(t.getId().toString())
                + "&metadata[slug]=" + enc(t.getSlug());
        JsonNode customer = stripePost("/v1/customers", form);
        t.setStripeCustomerId(customer.path("id").asText());
        t.setBillingStatus("customer_created");
        tenantRepository.save(t);
    }

    private InvoiceEntity createLocalInvoice(TenantEntity t, long amountCents, String currency, String status) {
        InvoiceEntity inv = new InvoiceEntity();
        inv.setId(UUID.randomUUID());
        inv.setTenantId(t.getId());
        inv.setAmountCents(amountCents);
        inv.setCurrency(currency == null ? "usd" : currency);
        inv.setStatus(status);
        inv.setCreatedAt(Instant.now());
        return invoiceRepository.save(inv);
    }

    private JsonNode stripePost(String path, String form) throws Exception {
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create("https://api.stripe.com" + path))
                .timeout(Duration.ofSeconds(30))
                .header("Authorization", "Bearer " + secretKey())
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form))
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() >= 400) {
            throw new IllegalStateException("Stripe " + resp.statusCode() + ": " + resp.body());
        }
        return mapper.readTree(resp.body());
    }

    private String secretKey() {
        return System.getenv().getOrDefault("STRIPE_SECRET_KEY", "");
    }

    /**
     * Verifies Stripe-Signature header (t=…,v1=…) using HMAC-SHA256 of {@code t.payload}.
     */
    static void verifyStripeSignature(String payload, String signatureHeader, String whsec) {
        if (signatureHeader == null || signatureHeader.isBlank()) {
            throw new IllegalArgumentException("Missing Stripe-Signature");
        }
        String timestamp = null;
        String v1 = null;
        for (String part : signatureHeader.split(",")) {
            String[] kv = part.trim().split("=", 2);
            if (kv.length != 2) continue;
            if ("t".equals(kv[0])) timestamp = kv[1];
            if ("v1".equals(kv[0])) v1 = kv[1];
        }
        if (timestamp == null || v1 == null) {
            throw new IllegalArgumentException("Invalid Stripe-Signature");
        }
        long ts;
        try {
            ts = Long.parseLong(timestamp);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid Stripe-Signature timestamp");
        }
        long now = Instant.now().getEpochSecond();
        if (Math.abs(now - ts) > 300) {
            throw new IllegalArgumentException("Stripe-Signature timestamp outside tolerance");
        }
        String secret = whsec.startsWith("whsec_") ? whsec.substring("whsec_".length()) : whsec;
        byte[] key = Base64.getDecoder().decode(secret);
        String signed = timestamp + "." + payload;
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            String expected = HexFormat.of().formatHex(mac.doFinal(signed.getBytes(StandardCharsets.UTF_8)));
            if (!constantTimeEquals(expected, v1)) {
                throw new IllegalArgumentException("Stripe-Signature mismatch");
            }
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("Stripe-Signature verification failed: " + e.getMessage(), e);
        }
    }

    private static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null || a.length() != b.length()) return false;
        int r = 0;
        for (int i = 0; i < a.length(); i++) r |= a.charAt(i) ^ b.charAt(i);
        return r == 0;
    }

    private String enc(String s) {
        return URLEncoder.encode(s == null ? "" : s, StandardCharsets.UTF_8);
    }

    /** Same env/property convention as {@code EdrActionGate.prodProfileActive()}. */
    static boolean prodProfileActive() {
        String profiles = System.getenv("SPRING_PROFILES_ACTIVE");
        if (profiles == null || profiles.isBlank()) {
            profiles = System.getProperty("spring.profiles.active", "");
        }
        for (String p : profiles.split(",")) {
            if ("prod".equalsIgnoreCase(p.trim())) return true;
        }
        return false;
    }
}
