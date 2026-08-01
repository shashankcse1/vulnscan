package com.vulnscan.engine.sbom;

import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.SbomRepository;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 38 — Dependency-Track-style SBOM component diff (added/removed/upgraded).
 */
@Service
public class SbomDiffService {

    private final SbomRepository sbomRepository;
    private final CycloneDxGenerator cycloneDxGenerator;

    public SbomDiffService(SbomRepository sbomRepository, CycloneDxGenerator cycloneDxGenerator) {
        this.sbomRepository = sbomRepository;
        this.cycloneDxGenerator = cycloneDxGenerator;
    }

    public Map<String, Object> diff(UUID baseId, UUID againstId) {
        SbomEntity base = sbomRepository.findById(baseId)
                .orElseThrow(() -> new IllegalArgumentException("Base SBOM not found"));
        SbomEntity against = sbomRepository.findById(againstId)
                .orElseThrow(() -> new IllegalArgumentException("Against SBOM not found"));
        Map<String, String> a;
        Map<String, String> b;
        try {
            a = cycloneDxGenerator.extractComponents(base.getContent() == null ? "{}" : base.getContent());
            b = cycloneDxGenerator.extractComponents(against.getContent() == null ? "{}" : against.getContent());
        } catch (Exception e) {
            throw new IllegalStateException("Failed to parse SBOM components: " + e.getMessage(), e);
        }
        Set<String> all = new LinkedHashSet<>();
        all.addAll(a.keySet());
        all.addAll(b.keySet());
        List<Map<String, Object>> added = new ArrayList<>();
        List<Map<String, Object>> removed = new ArrayList<>();
        List<Map<String, Object>> upgraded = new ArrayList<>();
        List<Map<String, Object>> unchanged = new ArrayList<>();
        for (String name : all) {
            boolean inA = a.containsKey(name);
            boolean inB = b.containsKey(name);
            String va = a.get(name);
            String vb = b.get(name);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("name", name);
            if (!inA && inB) {
                row.put("version", vb);
                added.add(row);
            } else if (inA && !inB) {
                row.put("version", va);
                removed.add(row);
            } else if (inA && inB && !String.valueOf(va).equals(String.valueOf(vb))) {
                row.put("from", va);
                row.put("to", vb);
                upgraded.add(row);
            } else {
                row.put("version", va);
                unchanged.add(row);
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("baseId", baseId.toString());
        out.put("againstId", againstId.toString());
        out.put("baseTarget", base.getTarget());
        out.put("againstTarget", against.getTarget());
        out.put("added", added.size());
        out.put("removed", removed.size());
        out.put("upgraded", upgraded.size());
        out.put("unchanged", unchanged.size());
        out.put("addedComponents", added.stream().limit(100).toList());
        out.put("removedComponents", removed.stream().limit(100).toList());
        out.put("upgradedComponents", upgraded.stream().limit(100).toList());
        out.put("cue", "SBOM component diff — Dependency-Track BOM compare lite");
        return out;
    }

    public Map<String, Object> diffApplication(UUID applicationId, UUID fromId, UUID toId) {
        SbomEntity from = sbomRepository.findById(fromId)
                .orElseThrow(() -> new IllegalArgumentException("from SBOM not found"));
        SbomEntity to = sbomRepository.findById(toId)
                .orElseThrow(() -> new IllegalArgumentException("to SBOM not found"));
        if (from.getApplicationId() != null && !from.getApplicationId().equals(applicationId)) {
            throw new IllegalArgumentException("from SBOM not linked to application");
        }
        if (to.getApplicationId() != null && !to.getApplicationId().equals(applicationId)) {
            throw new IllegalArgumentException("to SBOM not linked to application");
        }
        Map<String, Object> out = diff(fromId, toId);
        out.put("applicationId", applicationId.toString());
        return out;
    }
}
