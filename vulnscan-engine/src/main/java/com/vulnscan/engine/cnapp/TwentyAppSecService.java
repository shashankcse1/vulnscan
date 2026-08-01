package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.IastEventEntity;
import com.vulnscan.core.entity.RepositoryEntity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.entity.SuppressionEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.IastEventRepository;
import com.vulnscan.core.repository.RepositoryRepository;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.core.repository.SuppressionRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 24 Twenty Pack — appsec cues (11–15).
 */
@Service
public class TwentyAppSecService {

    private final FindingRepository findingRepository;
    private final SbomRepository sbomRepository;
    private final RepositoryRepository repositoryRepository;
    private final IastEventRepository iastEventRepository;
    private final SuppressionRepository suppressionRepository;

    public TwentyAppSecService(FindingRepository findingRepository,
                               SbomRepository sbomRepository,
                               RepositoryRepository repositoryRepository,
                               IastEventRepository iastEventRepository,
                               SuppressionRepository suppressionRepository) {
        this.findingRepository = findingRepository;
        this.sbomRepository = sbomRepository;
        this.repositoryRepository = repositoryRepository;
        this.iastEventRepository = iastEventRepository;
        this.suppressionRepository = suppressionRepository;
    }

    /** 11) Malicious package backlog. */
    public Map<String, Object> maliciousPackageBacklog(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() == FindingStatus.FIXED || f.getStatus() == FindingStatus.FALSE_POSITIVE) continue;
            boolean mal = f.getCategory() == FindingCategory.MALICIOUS_PACKAGE
                    || FortyPackSupport.fblob(f).contains("typosquat")
                    || FortyPackSupport.fblob(f).contains("malicious")
                    || FortyPackSupport.fblob(f).contains("brandjack");
            if (!mal) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = FortyPackSupport.baseFinding(f);
            row.put("reason", "malicious/typosquat package finding open");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Open MALICIOUS_PACKAGE / typosquat findings — SCA cue, not commercial malware feed");
    }

    /** 12) SCA packages missing from stored SBOMs. */
    public Map<String, Object> scaPackageMissingFromSbom(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        StringBuilder sbomBlob = new StringBuilder();
        for (SbomEntity s : sbomRepository.findAll()) {
            if (s.getContent() != null) sbomBlob.append(s.getContent().toLowerCase(Locale.ROOT)).append(' ');
        }
        String all = sbomBlob.toString();
        List<Map<String, Object>> items = new ArrayList<>();
        for (FindingEntity f : findings(tenantId)) {
            if (f.getStatus() == FindingStatus.FIXED) continue;
            if (f.getCategory() != FindingCategory.SCA && f.getCategory() != FindingCategory.CVE) continue;
            String pkg = f.getPackageName();
            if (pkg == null || pkg.isBlank()) continue;
            if (!all.isBlank() && all.contains(pkg.toLowerCase(Locale.ROOT))) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = FortyPackSupport.baseFinding(f);
            row.put("reason", "SCA package not present in stored SBOM content");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "SCA findings whose packageName is absent from SBOM blobs — inventory cue");
    }

    /** 13) Repos with HIGH findings and no owners. */
    public Map<String, Object> reposHighFindingsNoOwners(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (RepositoryEntity r : repositoryRepository.findAll()) {
            if (r.getOwners() != null && !r.getOwners().isBlank()) continue;
            int high = 0;
            for (FindingEntity f : findings(tenantId)) {
                if (f.getStatus() == FindingStatus.FIXED || f.getStatus() == FindingStatus.ACCEPTED) continue;
                if (f.getSeverity() != Severity.HIGH && f.getSeverity() != Severity.CRITICAL) continue;
                String loc = f.getLocation() == null ? "" : f.getLocation();
                String title = f.getTitle() == null ? "" : f.getTitle();
                if (loc.contains(r.getName()) || title.contains(r.getName())
                        || (r.getHtmlUrl() != null && loc.contains(r.getHtmlUrl()))) {
                    high++;
                }
            }
            if (high <= 0) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("repositoryId", r.getId().toString());
            row.put("name", r.getName());
            row.put("provider", r.getProvider() == null ? null : r.getProvider().name());
            row.put("highCriticalOpen", high);
            row.put("severity", "HIGH");
            row.put("reason", "repository with HIGH/CRITICAL findings and empty owners");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Repos lacking owners with open HIGH/CRITICAL findings — program cue");
    }

    /** 14) IAST language coverage gaps. */
    public Map<String, Object> iastLangCoverageGaps(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        Set<String> langs = new HashSet<>();
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (IastEventEntity e : iastEventRepository.findTop100ByOrderByCreatedAtDesc()) {
            String lang = e.getLanguage() == null || e.getLanguage().isBlank() ? "untagged" : e.getLanguage();
            langs.add(lang);
            counts.merge(lang, 1, Integer::sum);
        }
        List<Map<String, Object>> items = new ArrayList<>();
        // Gap: non-java languages with events (contract stub languages without Java agent)
        for (String lang : langs) {
            if ("java".equals(lang)) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("language", lang);
            row.put("events", counts.getOrDefault(lang, 0));
            row.put("severity", "MEDIUM");
            row.put("reason", "IAST events for language without in-tree runtime agent");
            items.add(row);
        }
        if (items.isEmpty() && langs.isEmpty()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("language", "none");
            row.put("events", 0);
            row.put("severity", "INFO");
            row.put("reason", "no IAST events yet — ingest samples/iast polyglot fixtures");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Wave 22 IAST language tags — coverage gaps for non-Java agents (contract stub)");
    }

    /** 15) Suppressions expiring without ticket. */
    public Map<String, Object> suppressionsExpiringUnticketed(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        Instant now = Instant.now();
        Instant horizon = now.plus(Duration.ofDays(30));
        List<Map<String, Object>> items = new ArrayList<>();
        for (SuppressionEntity s : suppressionRepository.findAll()) {
            if (s.getExpiresOn() == null) continue;
            if (s.getExpiresOn().isBefore(now) || s.getExpiresOn().isAfter(horizon)) continue;
            if (s.getTicket() != null && !s.getTicket().isBlank()) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("suppressionId", s.getId().toString());
            row.put("fingerprint", s.getFingerprint());
            row.put("reasonCode", s.getReasonCode() == null ? null : s.getReasonCode().name());
            row.put("expiresOn", s.getExpiresOn().toString());
            row.put("severity", "HIGH");
            row.put("reason", "suppression expires within 30d without ticket");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Accepted-risk suppressions nearing expiry without ticket ref — governance cue");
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
