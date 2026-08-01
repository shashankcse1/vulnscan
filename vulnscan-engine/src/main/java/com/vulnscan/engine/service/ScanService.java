package com.vulnscan.engine.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.correlate.CorrelationEngine;
import com.vulnscan.engine.correlate.ThreatIntelService;
import com.vulnscan.engine.orchestrator.FingerprintUtil;
import com.vulnscan.engine.orchestrator.RiskScorer;
import com.vulnscan.engine.orchestrator.ScanConcurrencyGuard;
import com.vulnscan.engine.remediation.PlaybookService;
import com.vulnscan.engine.resolve.ToolResolver;
import com.vulnscan.engine.security.SecretRedactor;
import com.vulnscan.engine.security.TargetValidator;
import com.vulnscan.engine.compliance.ComplianceTagger;
import com.vulnscan.engine.ownership.OwnershipService;
import com.vulnscan.engine.sla.FindingSlaService;
import com.vulnscan.engine.suppress.SuppressionService;
import com.vulnscan.engine.webhook.WebhookService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

@Service
public class ScanService {

    private static final Logger log = LoggerFactory.getLogger(ScanService.class);

    private final ScanJobRepository scanJobRepository;
    private final FindingRepository findingRepository;
    private final ToolResolver toolResolver;
    private final RiskScorer riskScorer;
    private final TargetValidator targetValidator;
    private final SecretRedactor secretRedactor;
    private final CorrelationEngine correlationEngine;
    private final SuppressionService suppressionService;
    private final com.vulnscan.engine.policy.IgnorePolicyService ignorePolicyService;
    private final AuditService auditService;
    private final WebhookService webhookService;
    private final ScanConcurrencyGuard concurrencyGuard;
    private final ThreatIntelService threatIntelService;
    private final PlaybookService playbookService;
    private final FindingSlaService findingSlaService;
    private final OwnershipService ownershipService;
    private final ComplianceTagger complianceTagger;
    private final ObjectMapper objectMapper = new ObjectMapper();

    public ScanService(ScanJobRepository scanJobRepository,
                       FindingRepository findingRepository,
                       ToolResolver toolResolver,
                       RiskScorer riskScorer,
                       TargetValidator targetValidator,
                       SecretRedactor secretRedactor,
                       CorrelationEngine correlationEngine,
                       SuppressionService suppressionService,
                       com.vulnscan.engine.policy.IgnorePolicyService ignorePolicyService,
                       AuditService auditService,
                       WebhookService webhookService,
                       ScanConcurrencyGuard concurrencyGuard,
                       ThreatIntelService threatIntelService,
                       PlaybookService playbookService,
                       FindingSlaService findingSlaService,
                       OwnershipService ownershipService,
                       ComplianceTagger complianceTagger) {
        this.scanJobRepository = scanJobRepository;
        this.findingRepository = findingRepository;
        this.toolResolver = toolResolver;
        this.riskScorer = riskScorer;
        this.targetValidator = targetValidator;
        this.secretRedactor = secretRedactor;
        this.correlationEngine = correlationEngine;
        this.suppressionService = suppressionService;
        this.ignorePolicyService = ignorePolicyService;
        this.auditService = auditService;
        this.webhookService = webhookService;
        this.concurrencyGuard = concurrencyGuard;
        this.threatIntelService = threatIntelService;
        this.playbookService = playbookService;
        this.findingSlaService = findingSlaService;
        this.ownershipService = ownershipService;
        this.complianceTagger = complianceTagger;
    }

    @Transactional
    public ScanJobEntity createScan(ScanTargetType type, String target, Map<String, String> options) {
        return createScan(type, target, options, null);
    }

    @Transactional
    public ScanJobEntity createScan(ScanTargetType type, String target, Map<String, String> options, UUID tenantId) {
        Map<String, String> opts = options == null ? Map.of() : options;
        ScanRequest probe = new ScanRequest(UUID.randomUUID(), target, opts);
        targetValidator.validate(type, probe);

        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(type);
        job.setTarget(target);
        job.setTenantId(tenantId);
        job.setStatus(ScanStatus.QUEUED);
        job.setCreatedAt(Instant.now());
        try {
            job.setOptionsJson(objectMapper.writeValueAsString(opts));
        } catch (Exception e) {
            job.setOptionsJson("{}");
        }
        ScanJobEntity saved = scanJobRepository.save(job);
        auditService.record("SCAN_CREATED", "api", "ScanJob", saved.getId().toString(),
                type + " " + target, tenantId);
        return saved;
    }

    @Async
    public void executeAsync(UUID scanId) {
        execute(scanId);
    }

    @Transactional
    public ScanJobEntity execute(UUID scanId) {
        ScanJobEntity job = scanJobRepository.findById(scanId)
                .orElseThrow(() -> new IllegalArgumentException("Scan not found: " + scanId));
        concurrencyGuard.acquire();
        job.setStatus(ScanStatus.RUNNING);
        job.setStartedAt(Instant.now());
        scanJobRepository.save(job);

        try {
            Map<String, String> options = new HashMap<>(readOptions(job.getOptionsJson()));
            if (job.getTenantId() != null) {
                options.put("_tenantId", job.getTenantId().toString());
            }
            ScanRequest request = new ScanRequest(job.getId(), job.getTarget(), options);
            targetValidator.validate(job.getTargetType(), request);

            ScanResult result = toolResolver.resolveAndScan(job.getTargetType(), request);
            List<FindingDraft> findings = new ArrayList<>(result.findings());
            findings.addAll(correlationEngine.correlate(findings));
            secretRedactor.apply(findings);
            for (FindingDraft draft : findings) {
                draft.setFingerprint(FingerprintUtil.ensureFingerprint(draft));
            }
            suppressionService.apply(findings);
            Path ignoreRoot = null;
            try {
                if (job.getTarget() != null && Files.isDirectory(Path.of(job.getTarget()))) {
                    ignoreRoot = Path.of(job.getTarget());
                }
            } catch (Exception ignored) {
            }
            ignorePolicyService.apply(findings, job.getTenantId(), ignoreRoot);
            job.setEnginesUsed(result.engineVersion());

            for (FindingDraft draft : findings) {
                job.addFinding(toEntity(draft, job));
            }
            job.setStatus(ScanStatus.COMPLETED);
            job.setFinishedAt(Instant.now());
            ScanJobEntity saved = scanJobRepository.save(job);
            auditService.record("SCAN_COMPLETED", "system", "ScanJob", saved.getId().toString(),
                    "findings=" + saved.getFindings().size());
            webhookService.notifyScanCompleted(saved, saved.getFindings().size());
            return saved;
        } catch (SecurityException e) {
            log.warn("Scan {} blocked by security policy: {}", scanId, e.getMessage());
            job.setStatus(ScanStatus.FAILED);
            job.setErrorMessage("SECURITY: " + e.getMessage());
            job.setFinishedAt(Instant.now());
            auditService.record("SCAN_BLOCKED", "system", "ScanJob", scanId.toString(), e.getMessage());
            return scanJobRepository.save(job);
        } catch (Exception e) {
            log.error("Scan {} failed", scanId, e);
            job.setStatus(ScanStatus.FAILED);
            job.setErrorMessage(safeMessage(e));
            job.setFinishedAt(Instant.now());
            auditService.record("SCAN_FAILED", "system", "ScanJob", scanId.toString(), safeMessage(e));
            return scanJobRepository.save(job);
        } finally {
            concurrencyGuard.release();
        }
    }

    @Transactional
    public ScanJobEntity createAndRun(ScanTargetType type, String target, Map<String, String> options) {
        return createAndRun(type, target, options, null);
    }

    @Transactional
    public ScanJobEntity createAndRun(ScanTargetType type, String target, Map<String, String> options, UUID tenantId) {
        ScanJobEntity job = createScan(type, target, options, tenantId);
        return execute(job.getId());
    }

    @Transactional(readOnly = true)
    public Optional<ScanJobEntity> get(UUID id) {
        Optional<ScanJobEntity> job = scanJobRepository.findById(id);
        job.ifPresent(j -> j.getFindings().size()); // initialize for ScanResponse mapping
        return job;
    }

    /** Soft-delete marker stamped by {@link #cancel} onto already-terminal jobs (see {@link #isSoftDeleted}). */
    private static final String SOFT_DELETE_ERROR = "deleted";

    @Transactional(readOnly = true)
    public List<ScanJobEntity> list() {
        return list(false);
    }

    /** @param includeDeleted when false (default), soft-deleted (cancel-of-terminal) jobs are hidden. */
    @Transactional(readOnly = true)
    public List<ScanJobEntity> list(boolean includeDeleted) {
        List<ScanJobEntity> jobs = scanJobRepository.findAll();
        jobs.forEach(j -> j.getFindings().size()); // initialize for response mapping
        return includeDeleted ? jobs : jobs.stream().filter(j -> !isSoftDeleted(j)).toList();
    }

    @Transactional(readOnly = true)
    public List<ScanJobEntity> listForTenant(UUID tenantId) {
        return listForTenant(tenantId, false);
    }

    @Transactional(readOnly = true)
    public List<ScanJobEntity> listForTenant(UUID tenantId, boolean includeDeleted) {
        if (tenantId == null) return list(includeDeleted);
        List<ScanJobEntity> jobs = scanJobRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        jobs.forEach(j -> j.getFindings().size());
        return includeDeleted ? jobs : jobs.stream().filter(j -> !isSoftDeleted(j)).toList();
    }

    /** List jobs with optional {@code status}/{@code targetType} filters (case-insensitive; blank/invalid = no filter). */
    @Transactional(readOnly = true)
    public List<ScanJobEntity> list(String status, String targetType) {
        return list(status, targetType, false);
    }

    @Transactional(readOnly = true)
    public List<ScanJobEntity> list(String status, String targetType, boolean includeDeleted) {
        return filterJobs(list(includeDeleted), status, targetType);
    }

    @Transactional(readOnly = true)
    public List<ScanJobEntity> listForTenant(UUID tenantId, String status, String targetType) {
        return listForTenant(tenantId, status, targetType, false);
    }

    @Transactional(readOnly = true)
    public List<ScanJobEntity> listForTenant(UUID tenantId, String status, String targetType, boolean includeDeleted) {
        return filterJobs(listForTenant(tenantId, includeDeleted), status, targetType);
    }

    /**
     * Jobs cancelled while already terminal (COMPLETED/FAILED/CANCELLED) are a soft-delete —
     * {@link #cancel} stamps {@code errorMessage="deleted"} on them (vs. {@code "cancelled by
     * user"} for jobs that were actually running). Hidden from list views by default; still
     * directly retrievable via {@code GET /scans/{id}} or with {@code includeDeleted=true}.
     */
    private static boolean isSoftDeleted(ScanJobEntity job) {
        return job.getStatus() == ScanStatus.CANCELLED
                && job.getErrorMessage() != null
                && job.getErrorMessage().toLowerCase(Locale.ROOT).contains(SOFT_DELETE_ERROR);
    }

    private List<ScanJobEntity> filterJobs(List<ScanJobEntity> jobs, String status, String targetType) {
        ScanStatus st = parseEnum(ScanStatus.class, status);
        ScanTargetType tt = parseEnum(ScanTargetType.class, targetType);
        if (st == null && tt == null) return jobs;
        return jobs.stream()
                .filter(j -> st == null || j.getStatus() == st)
                .filter(j -> tt == null || j.getTargetType() == tt)
                .toList();
    }

    private static <E extends Enum<E>> E parseEnum(Class<E> type, String value) {
        if (value == null || value.isBlank()) return null;
        try {
            return Enum.valueOf(type, value.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * Soft-cancel a scan job: PENDING/QUEUED/RUNNING jobs are marked CANCELLED; already-terminal
     * jobs (COMPLETED/FAILED/CANCELLED) are also set to CANCELLED with an explanatory error
     * message, acting as a soft-delete while keeping the row (and its findings) retrievable.
     */
    @Transactional
    public ScanJobEntity cancel(UUID id) {
        ScanJobEntity job = scanJobRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Scan not found: " + id));
        boolean wasActive = job.getStatus() == ScanStatus.PENDING
                || job.getStatus() == ScanStatus.QUEUED
                || job.getStatus() == ScanStatus.RUNNING;
        job.setStatus(ScanStatus.CANCELLED);
        job.setErrorMessage(wasActive ? "cancelled by user" : "deleted");
        if (job.getFinishedAt() == null) {
            job.setFinishedAt(Instant.now());
        }
        ScanJobEntity saved = scanJobRepository.save(job);
        // Force-initialize the lazy findings collection while the session is still open so
        // callers (e.g. ScanResponse.from) can safely read findingCount after this transactional
        // method returns and the persistence context has closed.
        saved.getFindings().size();
        auditService.record("SCAN_CANCELLED", "api", "ScanJob", id.toString(),
                wasActive ? "cancelled" : "soft-deleted", job.getTenantId());
        return saved;
    }

    /**
     * Soft-tenant visibility: when scoped, only jobs stamped with that tenant.
     * Unscoped (null) sees all — single-tenant VPC default.
     */
    public boolean visibleToTenant(ScanJobEntity job, UUID tenantId) {
        if (tenantId == null || job == null) return true;
        return tenantId.equals(job.getTenantId());
    }

    public List<FindingEntity> findings(UUID scanId) {
        return findingRepository.findByScanJobId(scanId);
    }

    /**
     * Filtered + paginated findings for a scan. {@code page} is 0-based; {@code size} defaults
     * to 100 when non-positive. Invalid/blank severity or category filters are ignored.
     */
    public List<FindingEntity> findings(UUID scanId, String severity, String category, int page, int size) {
        Severity sev = parseEnum(Severity.class, severity);
        FindingCategory cat = parseEnum(FindingCategory.class, category);
        int pageSize = size > 0 ? size : 100;
        int pageIndex = Math.max(page, 0);
        List<FindingEntity> all = findingRepository.findByScanJobId(scanId).stream()
                .filter(f -> sev == null || f.getSeverity() == sev)
                .filter(f -> cat == null || f.getCategory() == cat)
                .toList();
        int from = Math.min(pageIndex * pageSize, all.size());
        int to = Math.min(from + pageSize, all.size());
        return all.subList(from, to);
    }

    public Map<String, Object> attackPaths(UUID scanId) {
        if (scanJobRepository.findById(scanId).isEmpty()) {
            throw new IllegalArgumentException("Scan not found: " + scanId);
        }
        List<FindingDraft> drafts = findingRepository.findByScanJobId(scanId).stream()
                .map(this::toDraft).toList();
        var graph = correlationEngine.attackPaths(drafts);
        return Map.of(
                "scanId", scanId.toString(),
                "pathCount", graph.pathCount(),
                "nodes", graph.nodes(),
                "edges", graph.edges(),
                "paths", graph.paths()
        );
    }

    public List<ToolResolver.ScannerInfo> scanners() {
        return toolResolver.listScanners();
    }

    /**
     * Re-run correlation against persisted findings and append any new CORRELATION findings.
     * This is a real recompute — not a no-op acknowledgement.
     */
    @Transactional
    public Map<String, Object> recorrelate(UUID scanId) {
        ScanJobEntity job = scanJobRepository.findById(scanId)
                .orElseThrow(() -> new IllegalArgumentException("Scan not found: " + scanId));
        List<FindingEntity> existing = findingRepository.findByScanJobId(scanId);
        List<FindingDraft> drafts = existing.stream().map(this::toDraft).toList();
        List<FindingDraft> correlated = correlationEngine.correlate(new ArrayList<>(drafts));
        secretRedactor.apply(correlated);
        for (FindingDraft d : correlated) {
            d.setFingerprint(FingerprintUtil.ensureFingerprint(d));
        }
        suppressionService.apply(correlated);

        Set<String> known = existing.stream().map(FindingEntity::getFingerprint).collect(java.util.stream.Collectors.toSet());
        int added = 0;
        for (FindingDraft draft : correlated) {
            String fp = FingerprintUtil.ensureFingerprint(draft);
            if (known.contains(fp)) {
                continue;
            }
            job.addFinding(toEntity(draft, job));
            known.add(fp);
            added++;
        }
        for (FindingEntity f : existing) {
            if (f.getCveId() == null) continue;
            if (threatIntelService.isKev(f.getCveId())) {
                f.setKev(true);
                if (f.getEpss() == null) {
                    Double epss = threatIntelService.epss(f.getCveId());
                    f.setEpss(epss != null ? epss : 0.9);
                }
            } else if (f.getEpss() == null) {
                Double epss = threatIntelService.epss(f.getCveId());
                if (epss != null) f.setEpss(epss);
            }
        }
        scanJobRepository.save(job);
        auditService.record("SCAN_RECORRELATE", "api", "ScanJob", scanId.toString(), "added=" + added);
        return Map.of(
                "scanId", scanId.toString(),
                "status", "recorrelated",
                "correlationFindingsAdded", added,
                "totalFindings", findingRepository.findByScanJobId(scanId).size()
        );
    }

    private FindingDraft toDraft(FindingEntity f) {
        return new FindingDraft()
                .setTitle(f.getTitle())
                .setDescription(f.getDescription())
                .setSeverity(f.getSeverity())
                .setCategory(f.getCategory())
                .setSubCategory(f.getSubCategory())
                .setLanguage(f.getLanguage())
                .setEcosystem(f.getEcosystem())
                .setCveId(f.getCveId())
                .setCweId(f.getCweId())
                .setEpss(f.getEpss())
                .setKev(f.isKev())
                .setExposure(f.getExposure())
                .setComplianceTags(f.getComplianceTags())
                .setPackageName(f.getPackageName())
                .setPackageVersion(f.getPackageVersion())
                .setLocation(f.getLocation())
                .setRemediation(f.getRemediation())
                .setFingerprint(f.getFingerprint())
                .setRedacted(f.isRedacted())
                .setEngineUsed(f.getEngineUsed())
                .setRawTool(f.getRawTool())
                .setRawEvidence(f.getRawEvidence());
    }

    public Map<String, Object> diff(UUID currentId, UUID againstId) {
        List<FindingEntity> current = findingRepository.findByScanJobId(currentId);
        List<FindingEntity> against = findingRepository.findByScanJobId(againstId);
        Map<String, FindingEntity> prev = new HashMap<>();
        against.forEach(f -> prev.put(f.getFingerprint(), f));
        Map<String, FindingEntity> curr = new HashMap<>();
        current.forEach(f -> curr.put(f.getFingerprint(), f));

        List<String> neu = curr.keySet().stream().filter(k -> !prev.containsKey(k)).toList();
        List<String> fixed = prev.keySet().stream().filter(k -> !curr.containsKey(k)).toList();
        List<String> existing = new ArrayList<>();
        List<Map<String, Object>> regressed = new ArrayList<>();
        for (String fp : curr.keySet()) {
            if (!prev.containsKey(fp)) continue;
            FindingEntity c = curr.get(fp);
            FindingEntity p = prev.get(fp);
            if (severityOrdinal(c.getSeverity()) > severityOrdinal(p.getSeverity())) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("fingerprint", fp);
                row.put("id", c.getId().toString());
                row.put("title", c.getTitle());
                row.put("severity", c.getSeverity() == null ? null : c.getSeverity().name());
                row.put("previousSeverity", p.getSeverity() == null ? null : p.getSeverity().name());
                regressed.add(row);
            } else {
                existing.add(fp);
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("currentScanId", currentId.toString());
        out.put("againstScanId", againstId.toString());
        out.put("new", neu.size());
        out.put("fixed", fixed.size());
        out.put("existing", existing.size());
        out.put("regressed", regressed.size());
        out.put("newFingerprints", neu);
        out.put("fixedFingerprints", fixed);
        out.put("regressedFindings", regressed);
        out.put("cue", "Wave 34 rich diff — new/fixed/existing/regressed (severity increase)");
        return out;
    }

    private static int severityOrdinal(Severity severity) {
        if (severity == null) return 0;
        return switch (severity) {
            case CRITICAL -> 4;
            case HIGH -> 3;
            case MEDIUM -> 2;
            case LOW -> 1;
            case INFO -> 0;
        };
    }

    private FindingEntity toEntity(FindingDraft draft, ScanJobEntity job) {
        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setScanJob(job);
        f.setTitle(draft.getTitle());
        f.setDescription(draft.getDescription());
        f.setSeverity(draft.getSeverity());
        f.setCategory(draft.getCategory());
        f.setSubCategory(draft.getSubCategory());
        f.setLanguage(draft.getLanguage());
        f.setEcosystem(draft.getEcosystem());
        f.setCveId(draft.getCveId());
        f.setCweId(draft.getCweId());
        f.setEpss(draft.getEpss());
        f.setKev(draft.isKev());
        f.setExposure(draft.getExposure());
        complianceTagger.enrich(draft);
        f.setComplianceTags(draft.getComplianceTags());
        f.setPackageName(draft.getPackageName());
        f.setPackageVersion(draft.getPackageVersion());
        f.setLocation(draft.getLocation());
        playbookService.enrich(draft);
        f.setRemediation(draft.getRemediation());
        f.setPlaybookId(draft.getPlaybookId());
        f.setStatus(FindingStatus.OPEN);
        String fp = FingerprintUtil.ensureFingerprint(draft);
        draft.setFingerprint(fp);
        f.setFingerprint(fp);
        f.setRedacted(draft.isRedacted());
        f.setEngineUsed(draft.getEngineUsed() != null ? draft.getEngineUsed() : job.getEnginesUsed());
        f.setRawTool(draft.getRawTool());
        f.setRawEvidence(draft.getRawEvidence());
        f.setRiskScore(riskScorer.score(draft));
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        findingSlaService.apply(f, draft);
        f.setRepositoryId(job.getRepositoryId());
        f.setTenantId(job.getTenantId());
        ownershipService.applyHints(draft, f, job.getTarget(), job.getRepositoryId());
        return f;
    }

    @SuppressWarnings("unchecked")
    private Map<String, String> readOptions(String json) {
        try {
            Map<String, Object> raw = objectMapper.readValue(json, Map.class);
            Map<String, String> out = new HashMap<>();
            raw.forEach((k, v) -> out.put(k, String.valueOf(v)));
            return out;
        } catch (Exception e) {
            return Map.of();
        }
    }

    private String safeMessage(Exception e) {
        String msg = e.getMessage();
        if (msg == null || msg.isBlank()) return e.getClass().getSimpleName();
        return msg.length() > 500 ? msg.substring(0, 500) + "…" : msg;
    }
}
