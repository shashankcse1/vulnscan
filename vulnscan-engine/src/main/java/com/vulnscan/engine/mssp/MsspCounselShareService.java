package com.vulnscan.engine.mssp;

import com.vulnscan.core.entity.MsspCustomerEntity;
import com.vulnscan.core.repository.MsspCustomerRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.ci.SarifMergeBoardService;
import com.vulnscan.engine.compliance.EuCounselPackService;
import com.vulnscan.engine.tenant.TenantAccessGuard;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Wave 320 — MSSP counsel share cue (gap-brief + SARIF excerpt per customer).
 * In-memory lite — not full MSSP portal SaaS / not TDE.
 */
@Service
public class MsspCounselShareService {

    public static final String CUE =
            "MSSP counsel share lite — gap-brief + SARIF excerpt; not MSSP SaaS / not TDE";

    private final MsspCustomerRepository customerRepository;
    private final TenantAccessGuard tenantAccessGuard;
    private final ObjectProvider<EuCounselPackService> counselProvider;
    private final ObjectProvider<SarifMergeBoardService> sarifMergeProvider;
    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> shares = new ConcurrentHashMap<>();

    public MsspCounselShareService(MsspCustomerRepository customerRepository,
                                   TenantAccessGuard tenantAccessGuard,
                                   ObjectProvider<EuCounselPackService> counselProvider,
                                   ObjectProvider<SarifMergeBoardService> sarifMergeProvider,
                                   AuditService auditService) {
        this.customerRepository = customerRepository;
        this.tenantAccessGuard = tenantAccessGuard;
        this.counselProvider = counselProvider;
        this.sarifMergeProvider = sarifMergeProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> share(UUID customerId, Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        MsspCustomerEntity customer = customerRepository.findById(customerId)
                .orElseThrow(() -> new IllegalArgumentException("MSSP customer not found"));
        tenantAccessGuard.assertSameTenant(tenantId, customer.getTenantId());
        UUID customerTenantId = customer.getCustomerTenantId();

        Map<String, Object> counsel = Map.of();
        EuCounselPackService counselSvc = counselProvider.getIfAvailable();
        if (counselSvc != null) {
            try {
                Map<String, Object> brief = counselSvc.gapBrief(customerTenantId, "en");
                Map<String, Object> slim = new LinkedHashMap<>();
                slim.put("gapCount", brief.get("gapCount"));
                slim.put("wave", brief.get("wave"));
                Object sarifGaps = brief.get("sarifMergeGaps");
                if (sarifGaps instanceof Map<?, ?> sg) {
                    slim.put("sarifTaggedCount", sg.get("taggedCount"));
                }
                counsel = slim;
            } catch (Exception ignored) {
                counsel = Map.of("gapCount", 0, "available", false);
            }
        }

        Map<String, Object> sarif = Map.of();
        SarifMergeBoardService sarifSvc = sarifMergeProvider.getIfAvailable();
        if (sarifSvc != null) {
            try {
                Map<String, Object> excerpt = sarifSvc.excerpt(customerTenantId);
                Map<String, Object> slim = new LinkedHashMap<>();
                slim.put("itemCount", excerpt.get("itemCount"));
                slim.put("taggedCount", excerpt.get("taggedCount"));
                slim.put("byArticle", excerpt.get("byArticle"));
                sarif = slim;
            } catch (Exception ignored) {
                sarif = Map.of("itemCount", 0, "taggedCount", 0);
            }
        }

        String shareId = UUID.randomUUID().toString();
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("shareId", shareId);
        payload.put("customerId", customerId.toString());
        payload.put("customerTenantId", customerTenantId == null ? null : customerTenantId.toString());
        payload.put("counselGapCount", counsel.getOrDefault("gapCount", 0));
        payload.put("sarifTaggedCount", sarif.getOrDefault("taggedCount", 0));
        payload.put("counsel", counsel);
        payload.put("sarifMergeExcerpt", sarif);
        payload.put("createdAt", Instant.now().toString());
        payload.put("dryRun", dryRun);
        payload.put("wave", 320);
        payload.put("cue", CUE);

        if (!dryRun) {
            shares.put(tenantKey(tenantId) + "|" + shareId, payload);
            auditService.record("MSSP_COUNSEL_SHARE", actor, "MsspCounselShare", customerId.toString(),
                    "gaps=" + payload.get("counselGapCount"), tenantId);
        }

        return payload;
    }

    public Map<String, Object> latest(UUID tenantId) {
        Map<String, Object> latest = null;
        String prefix = tenantKey(tenantId) + "|";
        for (Map.Entry<String, Map<String, Object>> e : shares.entrySet()) {
            if (!e.getKey().startsWith(prefix)) continue;
            latest = e.getValue();
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("available", latest != null);
        out.put("share", latest == null ? Map.of() : latest);
        out.put("wave", 320);
        out.put("cue", CUE);
        return out;
    }

    private static String tenantKey(UUID tenantId) {
        return tenantId == null ? "_global" : tenantId.toString();
    }
}
