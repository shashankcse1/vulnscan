package com.vulnscan.engine.license;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.builtin.BuiltinLicenseEngine;
import org.springframework.stereotype.Service;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Wave 39 — FOSSA/Mend-lite license inventory from findings + package manifests.
 */
@Service
public class LicenseInventoryService {

    private static final Pattern PKG_LICENSE = Pattern.compile(
            "\"license\"\\s*:\\s*\"([^\"]+)\"", Pattern.CASE_INSENSITIVE);

    private final FindingRepository findingRepository;
    private final BuiltinLicenseEngine licenseEngine;

    public LicenseInventoryService(FindingRepository findingRepository,
                                   BuiltinLicenseEngine licenseEngine) {
        this.findingRepository = findingRepository;
        this.licenseEngine = licenseEngine;
    }

    public Map<String, Object> inventory(UUID tenantId, Path scanRoot) {
        Map<String, Map<String, Object>> byId = new LinkedHashMap<>();
        for (FindingEntity f : findingRepository.findAll()) {
            if (tenantId != null && f.getTenantId() != null && !tenantId.equals(f.getTenantId())) continue;
            if (f.getCategory() != FindingCategory.LICENSE) continue;
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            String id = extractLicenseId(f.getTitle(), f.getFingerprint());
            if (id == null) continue;
            Map<String, Object> row = byId.computeIfAbsent(id, k -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("licenseId", k);
                m.put("findingCount", 0);
                m.put("denied", licenseEngine.denySet().contains(k));
                m.put("allowed", licenseEngine.allowSet().contains(k));
                m.put("locations", new ArrayList<String>());
                return m;
            });
            row.put("findingCount", ((Number) row.get("findingCount")).intValue() + 1);
            @SuppressWarnings("unchecked")
            List<String> locs = (List<String>) row.get("locations");
            if (f.getLocation() != null && locs.size() < 10) locs.add(f.getLocation());
        }
        if (scanRoot != null && Files.isDirectory(scanRoot)) {
            for (String lic : detectFromManifests(scanRoot)) {
                byId.computeIfAbsent(lic, k -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("licenseId", k);
                    m.put("findingCount", 0);
                    m.put("denied", licenseEngine.denySet().contains(k));
                    m.put("allowed", licenseEngine.allowSet().contains(k));
                    m.put("locations", new ArrayList<String>());
                    m.put("fromManifest", true);
                    return m;
                });
            }
        }
        List<Map<String, Object>> licenses = new ArrayList<>(byId.values());
        long denied = licenses.stream().filter(l -> Boolean.TRUE.equals(l.get("denied"))).count();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", licenses.size());
        out.put("deniedCount", denied);
        out.put("policyDeny", licenseEngine.denySet());
        out.put("policyAllow", licenseEngine.allowSet());
        out.put("licenses", licenses);
        out.put("cue", "License inventory lite — findings + package.json license fields");
        return out;
    }

    private Set<String> detectFromManifests(Path root) {
        Set<String> out = new LinkedHashSet<>();
        Path pkg = root.resolve("package.json");
        if (Files.isRegularFile(pkg)) {
            try {
                Matcher m = PKG_LICENSE.matcher(Files.readString(pkg));
                while (m.find()) out.add(m.group(1).trim().toUpperCase(Locale.ROOT));
            } catch (Exception ignored) {
            }
        }
        return out;
    }

    private static String extractLicenseId(String title, String fingerprint) {
        if (title != null && title.toLowerCase(Locale.ROOT).contains("denied license detected:")) {
            return title.substring(title.indexOf(':') + 1).trim().toUpperCase(Locale.ROOT);
        }
        if (fingerprint != null && fingerprint.startsWith("license|")) {
            String[] p = fingerprint.split("\\|");
            if (p.length >= 2) return p[1].toUpperCase(Locale.ROOT);
        }
        return null;
    }
}
