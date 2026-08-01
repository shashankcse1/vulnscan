package com.vulnscan.engine.supplychain;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Wave 42 — supply-chain attestation / SLSA cue summary from PROVENANCE findings.
 */
@Service
public class SupplyChainAttestService {

    private final FindingRepository findingRepository;

    public SupplyChainAttestService(FindingRepository findingRepository) {
        this.findingRepository = findingRepository;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> attestationsSummary(int limit) {
        int cap = Math.max(1, Math.min(limit, 100));
        Map<String, Long> bySub = new LinkedHashMap<>();
        long unsigned = 0;
        long slsaCue = 0;
        long digestOnly = 0;
        List<Map<String, Object>> samples = new ArrayList<>();
        for (FindingEntity f : findingRepository.findAll()) {
            if (f.getCategory() != FindingCategory.PROVENANCE) continue;
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN
                    && f.getStatus() != FindingStatus.FIXED) {
                // still count informational verified findings
            }
            String sub = f.getSubCategory() == null ? "OTHER" : f.getSubCategory();
            bySub.merge(sub, 1L, Long::sum);
            String blob = ((f.getTitle() == null ? "" : f.getTitle()) + "|"
                    + (f.getDescription() == null ? "" : f.getDescription()) + "|"
                    + sub).toLowerCase(Locale.ROOT);
            if (blob.contains("unsigned") || "UNSIGNED".equals(sub) || "UNSIGNED_OR_INVALID".equals(sub)) {
                unsigned++;
            }
            if (blob.contains("slsa") || "SLSA_ATTESTATION_PRESENT".equals(sub)
                    || "SLSA_ATTESTATION_MISSING".equals(sub)) {
                slsaCue++;
            }
            if ("DIGEST_ONLY".equals(sub)) digestOnly++;
            if (samples.size() < cap) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("id", f.getId().toString());
                row.put("title", f.getTitle());
                row.put("severity", f.getSeverity() == null ? null : f.getSeverity().name());
                row.put("subCategory", sub);
                row.put("location", f.getLocation());
                samples.add(row);
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("bySubCategory", bySub);
        out.put("unsignedCount", unsigned);
        out.put("digestOnlyCount", digestOnly);
        out.put("slsaCueCount", slsaCue);
        out.put("samples", samples);
        out.put("cue", "Supply-chain attestation / SLSA cues from PROVENANCE findings (not a full SLSA verifier)");
        return out;
    }
}
