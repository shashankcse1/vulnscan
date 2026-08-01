package com.vulnscan.engine.service;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.EdrAgentEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RepositoryEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.EdrAgentRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RepositoryRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.core.repository.SuppressionRepository;
import com.vulnscan.engine.ownership.OwnershipService;
import com.vulnscan.engine.program.ExceptionRegisterService;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

@Service
public class MetricsService {

    private final RepositoryRepository repositoryRepository;
    private final ScanJobRepository scanJobRepository;
    private final FindingRepository findingRepository;
    private final CloudAssetRepository cloudAssetRepository;
    private final EdrAgentRepository edrAgentRepository;
    private final OwnershipService ownershipService;
    private final SuppressionRepository suppressionRepository;
    private final ExceptionRegisterService exceptionRegisterService;

    public MetricsService(RepositoryRepository repositoryRepository,
                          ScanJobRepository scanJobRepository,
                          FindingRepository findingRepository,
                          CloudAssetRepository cloudAssetRepository,
                          EdrAgentRepository edrAgentRepository,
                          OwnershipService ownershipService,
                          SuppressionRepository suppressionRepository,
                          ExceptionRegisterService exceptionRegisterService) {
        this.repositoryRepository = repositoryRepository;
        this.scanJobRepository = scanJobRepository;
        this.findingRepository = findingRepository;
        this.cloudAssetRepository = cloudAssetRepository;
        this.edrAgentRepository = edrAgentRepository;
        this.ownershipService = ownershipService;
        this.suppressionRepository = suppressionRepository;
        this.exceptionRegisterService = exceptionRegisterService;
    }

    public Map<String, Object> overview() {
        return overview(null);
    }

    public Map<String, Object> overview(UUID tenantId) {
        Map<String, Object> m = new LinkedHashMap<>();
        long repos = repositoryRepository.count();
        long scans = tenantId == null
                ? scanJobRepository.count()
                : scanJobRepository.findByTenantIdOrderByCreatedAtDesc(tenantId).size();
        long completed = scanJobRepository.findByStatus(ScanStatus.COMPLETED).stream()
                .filter(j -> tenantId == null || tenantId.equals(j.getTenantId())).count();
        long failed = scanJobRepository.findByStatus(ScanStatus.FAILED).stream()
                .filter(j -> tenantId == null || tenantId.equals(j.getTenantId())).count();
        long running = scanJobRepository.findByStatus(ScanStatus.RUNNING).stream()
                .filter(j -> tenantId == null || tenantId.equals(j.getTenantId())).count();
        m.put("reposDiscovered", repos);
        m.put("totalScans", scans);
        m.put("completedScans", completed);
        m.put("failedScans", failed);
        m.put("runningScans", running);
        m.put("tenantId", tenantId == null ? null : tenantId.toString());
        m.put("openCritical", countSeverity(tenantId, Severity.CRITICAL));
        m.put("openHigh", countSeverity(tenantId, Severity.HIGH));
        m.put("openMedium", countSeverity(tenantId, Severity.MEDIUM));
        m.put("openLow", countSeverity(tenantId, Severity.LOW));
        m.put("openSecrets", countCategory(tenantId, FindingCategory.SECRET));
        m.put("agentGaps", countCategory(tenantId, FindingCategory.AGENT_GAP));
        m.put("licenseViolations", countCategory(tenantId, FindingCategory.LICENSE));
        m.put("severityBreakdown", severityBreakdown(tenantId));
        m.put("scansByType", scansByType());
        m.put("reposByLanguage", reposByLanguage());
        m.putAll(boardMetrics(repos, tenantId));
        return m;
    }

    private long countSeverity(UUID tenantId, Severity severity) {
        return tenantId == null
                ? findingRepository.countBySeverity(severity)
                : findingRepository.countByTenantIdAndSeverity(tenantId, severity);
    }

    private long countCategory(UUID tenantId, FindingCategory category) {
        return tenantId == null
                ? findingRepository.countByCategory(category)
                : findingRepository.countByTenantIdAndCategory(tenantId, category);
    }

    private Map<String, Object> boardMetrics(long repos, UUID tenantId) {
        Map<String, Object> board = new LinkedHashMap<>();
        long scannedRepos = repositoryRepository.findAll().stream()
                .filter(r -> r.getLastScannedAt() != null)
                .count();
        double repoCoveragePct = repos == 0 ? 0.0 : Math.round(1000.0 * scannedRepos / repos) / 10.0;

        List<FindingEntity> top = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);
        Instant now = Instant.now();
        long slaOverdue = top.stream().filter(FindingEntity::isSlaBreached).count();
        long unassignedCritical = top.stream()
                .filter(f -> f.getSeverity() == Severity.CRITICAL)
                .filter(f -> f.getAssignee() == null || f.getAssignee().isBlank())
                .filter(f -> f.getStatus() == null || f.getStatus() == FindingStatus.OPEN)
                .count();

        long publicAssets = tenantId == null
                ? cloudAssetRepository.countByPublicExposureTrue()
                : cloudAssetRepository.countByTenantIdAndPublicExposureTrue(
                        com.vulnscan.core.tenant.TenantScope.normalize(tenantId));
        List<CloudAssetEntity> assets = tenantId == null
                ? cloudAssetRepository.findAll()
                : cloudAssetRepository.findByTenantId(com.vulnscan.core.tenant.TenantScope.normalize(tenantId));
        long barePublicCompute = assets.stream()
                .filter(CloudAssetEntity::isPublicExposure)
                .filter(a -> {
                    String t = a.getAssetType() == null ? "" : a.getAssetType().toLowerCase(Locale.ROOT);
                    return t.contains("instance") || t.contains("vm") || t.contains("compute")
                            || t.contains("ec2") || t.contains("aks") || t.contains("gke")
                            || t.contains("eks") || t.contains("node");
                })
                .count();

        List<EdrAgentEntity> agents = edrAgentRepository.findAll();
        long edrAgents = agents.size();
        long edrHealthy = agents.stream()
                .filter(a -> a.getStatus() != null
                        && (a.getStatus().equalsIgnoreCase("online")
                        || a.getStatus().equalsIgnoreCase("healthy")
                        || a.getStatus().equalsIgnoreCase("normal")))
                .count();
        double edrHealthPct = edrAgents == 0 ? 0.0 : Math.round(1000.0 * edrHealthy / edrAgents) / 10.0;

        Map<String, Object> ownership = ownershipService.unassignedSummary(top);
        Map<String, Long> aging = agingBuckets(top, now);
        Map<String, Long> byStatus = statusBreakdown(top);
        double mttrDays = meanTimeToRemediateDays(top);

        Map<String, Object> exceptions = exceptionRegisterService.register();

        board.put("repoCoveragePct", repoCoveragePct);
        board.put("reposScanned", scannedRepos);
        board.put("slaOverdue", slaOverdue);
        board.put("unassignedCritical", unassignedCritical);
        board.put("publicCloudAssets", publicAssets);
        board.put("barePublicCompute", barePublicCompute);
        board.put("edrAgents", edrAgents);
        board.put("edrHealthy", edrHealthy);
        board.put("edrHealthPct", edrHealthPct);
        board.put("ownership", ownership);
        board.put("agingBuckets", aging);
        board.put("statusBreakdown", byStatus);
        board.put("mttrDays", mttrDays);
        board.put("activeWaivers", exceptions.get("active"));
        board.put("expiringWaivers14d", exceptions.get("expiring14d"));
        board.put("waiversByReasonCode", exceptions.get("byReasonCode"));
        board.put("totalSuppressions", suppressionRepository.count());
        return board;
    }

    private static Map<String, Long> agingBuckets(List<FindingEntity> findings, Instant now) {
        long d0_7 = 0, d8_30 = 0, d31_90 = 0, d90p = 0;
        for (FindingEntity f : findings) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            Instant first = f.getFirstSeen() == null ? now : f.getFirstSeen();
            long days = Duration.between(first, now).toDays();
            if (days <= 7) d0_7++;
            else if (days <= 30) d8_30++;
            else if (days <= 90) d31_90++;
            else d90p++;
        }
        Map<String, Long> m = new LinkedHashMap<>();
        m.put("0-7d", d0_7);
        m.put("8-30d", d8_30);
        m.put("31-90d", d31_90);
        m.put("90d+", d90p);
        return m;
    }

    private static Map<String, Long> statusBreakdown(List<FindingEntity> findings) {
        Map<String, Long> out = new LinkedHashMap<>();
        for (FindingStatus s : FindingStatus.values()) {
            out.put(s.name(), 0L);
        }
        for (FindingEntity f : findings) {
            FindingStatus st = f.getStatus() == null ? FindingStatus.OPEN : f.getStatus();
            out.merge(st.name(), 1L, Long::sum);
        }
        return out;
    }

    private static double meanTimeToRemediateDays(List<FindingEntity> findings) {
        long sumHours = 0;
        long n = 0;
        for (FindingEntity f : findings) {
            if (f.getStatus() != FindingStatus.FIXED) continue;
            if (f.getFirstSeen() == null || f.getLastSeen() == null) continue;
            long hours = Duration.between(f.getFirstSeen(), f.getLastSeen()).toHours();
            if (hours < 0) continue;
            sumHours += hours;
            n++;
        }
        if (n == 0) return 0.0;
        return Math.round((sumHours / 24.0 / n) * 10.0) / 10.0;
    }

    private Map<String, Long> severityBreakdown(UUID tenantId) {
        Map<String, Long> out = new LinkedHashMap<>();
        for (Severity s : Severity.values()) {
            out.put(s.name(), countSeverity(tenantId, s));
        }
        return out;
    }

    private Map<String, Long> scansByType() {
        Map<String, Long> out = new TreeMap<>();
        for (ScanJobEntity job : scanJobRepository.findAll()) {
            if (job.getTargetType() == null) continue;
            String key = job.getTargetType().name();
            out.put(key, out.getOrDefault(key, 0L) + 1);
        }
        return out;
    }

    private Map<String, Long> reposByLanguage() {
        Map<String, Long> out = new TreeMap<>();
        List<RepositoryEntity> repos = repositoryRepository.findAll();
        for (RepositoryEntity r : repos) {
            String langs = r.getLanguages();
            if (langs == null || langs.isBlank()) {
                out.put("unknown", out.getOrDefault("unknown", 0L) + 1);
                continue;
            }
            for (String part : langs.split("[,;|/]")) {
                String lang = part.trim().toLowerCase();
                if (lang.isBlank()) continue;
                out.put(lang, out.getOrDefault(lang, 0L) + 1);
            }
        }
        return out;
    }
}
