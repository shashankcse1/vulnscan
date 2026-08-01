package com.vulnscan.engine.sbom;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.orchestrator.FingerprintUtil;
import com.vulnscan.engine.orchestrator.RiskScorer;
import com.vulnscan.engine.osv.OsvClient;
import com.vulnscan.engine.security.SecretRedactor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class SbomReevalService {

    private final SbomRepository sbomRepository;
    private final ScanJobRepository scanJobRepository;
    private final CycloneDxGenerator cycloneDxGenerator;
    private final OsvClient osvClient;
    private final RiskScorer riskScorer;
    private final SecretRedactor secretRedactor;
    private final AuditService auditService;

    public SbomReevalService(SbomRepository sbomRepository,
                             ScanJobRepository scanJobRepository,
                             CycloneDxGenerator cycloneDxGenerator,
                             OsvClient osvClient,
                             RiskScorer riskScorer,
                             SecretRedactor secretRedactor,
                             AuditService auditService) {
        this.sbomRepository = sbomRepository;
        this.scanJobRepository = scanJobRepository;
        this.cycloneDxGenerator = cycloneDxGenerator;
        this.osvClient = osvClient;
        this.riskScorer = riskScorer;
        this.secretRedactor = secretRedactor;
        this.auditService = auditService;
    }

    public List<Map<String, Object>> list(int limit) {
        int cap = Math.max(1, Math.min(limit, 200));
        return sbomRepository.findAll().stream()
                .sorted(Comparator.comparing(SbomEntity::getCreatedAt,
                        Comparator.nullsLast(Comparator.reverseOrder())))
                .limit(cap)
                .map(s -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("id", s.getId().toString());
                    m.put("target", s.getTarget());
                    m.put("scanJobId", s.getScanJobId() == null ? null : s.getScanJobId().toString());
                    m.put("imageDigest", s.getImageDigest());
                    m.put("applicationId", s.getApplicationId() == null ? null : s.getApplicationId().toString());
                    m.put("createdAt", s.getCreatedAt() == null ? null : s.getCreatedAt().toString());
                    m.put("lastReevalAt", s.getLastReevalAt() == null ? null : s.getLastReevalAt().toString());
                    return m;
                })
                .toList();
    }

    @Transactional
    public Map<String, Object> reevaluateAll(int limit) {
        int cap = Math.max(1, Math.min(limit, 50));
        List<SbomEntity> sboms = sbomRepository.findAll().stream()
                .sorted(Comparator.comparing((SbomEntity s) -> s.getLastReevalAt() == null
                                ? Instant.EPOCH : s.getLastReevalAt()))
                .limit(cap)
                .toList();
        List<Map<String, Object>> results = new ArrayList<>();
        int findings = 0;
        for (SbomEntity s : sboms) {
            Map<String, Object> one = reevaluate(s.getId());
            findings += ((Number) one.getOrDefault("osvFindings", 0)).intValue();
            results.add(one);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("reevaluated", results.size());
        out.put("osvFindings", findings);
        out.put("results", results);
        return out;
    }

    @Transactional
    public Map<String, Object> reevaluate(UUID sbomId) {
        SbomEntity sbom = sbomRepository.findById(sbomId)
                .orElseThrow(() -> new IllegalArgumentException("SBOM not found"));
        try {
            Map<String, String> comps = cycloneDxGenerator.extractComponents(sbom.getContent());
            List<FindingDraft> findings = osvClient.queryComponents(comps);
            secretRedactor.apply(findings);

            ScanJobEntity job = new ScanJobEntity();
            job.setId(UUID.randomUUID());
            job.setTargetType(ScanTargetType.SBOM);
            job.setTarget(sbom.getTarget());
            job.setStatus(ScanStatus.RUNNING);
            job.setCreatedAt(Instant.now());
            job.setStartedAt(Instant.now());
            job.setOptionsJson("{\"reeval\":true,\"sbomId\":\"" + sbomId + "\"}");
            job.setEnginesUsed("osv.dev");

            String digest = sbom.getImageDigest() == null ? "" : sbom.getImageDigest();
            for (FindingDraft draft : findings) {
                FindingEntity f = new FindingEntity();
                f.setId(UUID.randomUUID());
                f.setTitle(draft.getTitle());
                f.setDescription(draft.getDescription());
                f.setSeverity(draft.getSeverity());
                f.setCategory(draft.getCategory());
                f.setCveId(draft.getCveId());
                f.setPackageName(draft.getPackageName());
                f.setPackageVersion(draft.getPackageVersion());
                f.setEcosystem(draft.getEcosystem());
                // Preserve digest for Phase B image-agentless joins
                String loc = draft.getLocation() == null ? "" : draft.getLocation();
                if (!digest.isBlank() && !loc.toLowerCase().contains("sha256:")) {
                    loc = (loc.isBlank() ? digest : loc + " @" + digest);
                }
                f.setLocation(loc);
                f.setRemediation(draft.getRemediation());
                f.setFingerprint(FingerprintUtil.ensureFingerprint(draft));
                f.setEngineUsed(draft.getEngineUsed());
                f.setRawTool(draft.getRawTool());
                f.setStatus(FindingStatus.OPEN);
                f.setRiskScore(riskScorer.score(draft));
                f.setFirstSeen(Instant.now());
                f.setLastSeen(Instant.now());
                job.addFinding(f);
            }
            job.setStatus(ScanStatus.COMPLETED);
            job.setFinishedAt(Instant.now());
            scanJobRepository.save(job);

            sbom.setLastReevalAt(Instant.now());
            sbomRepository.save(sbom);
            auditService.record("SBOM_REEVAL", "api", "Sbom", sbomId.toString(),
                    "components=" + comps.size() + " findings=" + findings.size());

            return Map.of(
                    "sbomId", sbomId.toString(),
                    "components", comps.size(),
                    "osvFindings", findings.size(),
                    "scanId", job.getId().toString(),
                    "lastReevalAt", sbom.getLastReevalAt().toString()
            );
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("SBOM reevaluation failed: " + e.getMessage(), e);
        }
    }
}
