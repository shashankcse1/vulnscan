package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 25 Next-20 Pack — appsec cues (11–15).
 */
@Service
public class Next20AppSecService {

    private final FindingRepository findingRepository;
    private final SbomRepository sbomRepository;

    public Next20AppSecService(FindingRepository findingRepository, SbomRepository sbomRepository) {
        this.findingRepository = findingRepository;
        this.sbomRepository = sbomRepository;
    }

    /** 11) Secrets found in IaC paths. */
    public Map<String, Object> secretsInIac(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() == FindingStatus.FIXED || f.getStatus() == FindingStatus.FALSE_POSITIVE) continue;
            if (f.getCategory() != FindingCategory.SECRET && f.getCategory() != FindingCategory.MISCONFIG) continue;
            String loc = FortyPackSupport.fblob(f);
            if (!(loc.contains(".tf") || loc.contains("terraform") || loc.contains("cloudformation")
                    || loc.contains("pulumi") || loc.contains(".yaml")
                    || loc.contains("kustomization") || loc.contains("helm/") || loc.contains("iac"))) {
                if (f.getCategory() != FindingCategory.SECRET) continue;
                if (!loc.contains("infra") && !loc.contains("deploy")) continue;
            }
            if (f.getCategory() != FindingCategory.SECRET
                    && !loc.contains("secret") && !loc.contains("password") && !loc.contains("apikey")) {
                continue;
            }
            if (items.size() >= cap) break;
            Map<String, Object> row = FortyPackSupport.baseFinding(f);
            row.put("reason", "secret/misconfig in IaC or infra path");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "SECRET/MISCONFIG findings under IaC paths — not live terraform plan scanner");
    }

    /** 12) Open CVEs with high EPSS. */
    public Map<String, Object> cveEpssHighOpen(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() == FindingStatus.FIXED || f.getStatus() == FindingStatus.ACCEPTED) continue;
            if (f.getEpss() == null || f.getEpss() < 0.5) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = FortyPackSupport.baseFinding(f);
            row.put("epss", f.getEpss());
            row.put("reason", "open finding with EPSS ≥ 0.5");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Open findings with elevated EPSS — threat-intel cue on stored scores");
    }

    /** 13) Provenance / unsigned supply-chain findings. */
    public Map<String, Object> provenanceGaps(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() == FindingStatus.FIXED) continue;
            boolean prov = f.getCategory() == FindingCategory.PROVENANCE
                    || FortyPackSupport.fblob(f).contains("unsigned")
                    || FortyPackSupport.fblob(f).contains("provenance")
                    || FortyPackSupport.fblob(f).contains("attestation")
                    || FortyPackSupport.fblob(f).contains("cosign")
                    || FortyPackSupport.fblob(f).contains("slsa");
            if (!prov) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = FortyPackSupport.baseFinding(f);
            row.put("reason", "provenance / unsigned / attestation gap");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "PROVENANCE and unsigned/attestation findings — supply-chain cue");
    }

    /** 14) Stale SBOMs (no re-eval). */
    public Map<String, Object> staleSbomReeval(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        Instant cut = Instant.now().minus(Duration.ofDays(30));
        List<Map<String, Object>> items = new ArrayList<>();
        for (SbomEntity s : sbomRepository.findAll()) {
            Instant ref = s.getLastReevalAt() != null ? s.getLastReevalAt() : s.getCreatedAt();
            if (ref != null && ref.isAfter(cut)) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("sbomId", s.getId().toString());
            row.put("target", s.getTarget());
            row.put("format", s.getFormat());
            row.put("imageDigest", s.getImageDigest());
            row.put("lastReevalAt", s.getLastReevalAt() == null ? null : s.getLastReevalAt().toString());
            row.put("createdAt", s.getCreatedAt() == null ? null : s.getCreatedAt().toString());
            row.put("severity", "MEDIUM");
            row.put("reason", "SBOM not re-evaluated in 30d");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Stored SBOMs stale vs re-eval clock — continuous SBOM cue");
    }

    /** 15) Web/DAST XSS / injection backlog. */
    public Map<String, Object> webAppXssBacklog(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() == FindingStatus.FIXED || f.getStatus() == FindingStatus.FALSE_POSITIVE) continue;
            if (f.getCategory() != FindingCategory.DAST && f.getCategory() != FindingCategory.SAST
                    && f.getCategory() != FindingCategory.NETWORK) continue;
            String blob = FortyPackSupport.fblob(f);
            if (!(blob.contains("xss") || blob.contains("cross-site") || blob.contains("injection")
                    || blob.contains("sqli") || blob.contains("ssrf") || blob.contains("rce"))) {
                continue;
            }
            if (f.getSeverity() != Severity.CRITICAL && f.getSeverity() != Severity.HIGH
                    && f.getSeverity() != Severity.MEDIUM) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = FortyPackSupport.baseFinding(f);
            row.put("reason", "web/injection class finding still open");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Open XSS/injection DAST/SAST findings — AppSec backlog cue");
    }

    private List<FindingEntity> findings(UUID tenantId) {
        List<FindingEntity> all = findingRepository.findTop200ByOrderByRiskScoreDesc();
        if (tenantId == null) return all;
        UUID t = TenantScope.normalize(tenantId);
        List<FindingEntity> out = new ArrayList<>();
        for (FindingEntity f : all) {
            if (f.getTenantId() == null || t.equals(f.getTenantId())) out.add(f);
        }
        return out;
    }
}
