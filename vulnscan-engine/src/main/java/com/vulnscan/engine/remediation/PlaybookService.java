package com.vulnscan.engine.remediation;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.spi.FindingDraft;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.stereotype.Service;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Remediation playbooks (best-practice runbooks) matched to findings.
 */
@Service
public class PlaybookService {

    private final ObjectMapper yaml = new ObjectMapper(new YAMLFactory());
    private final FindingRepository findingRepository;
    private volatile List<JsonNode> cached;

    public PlaybookService(FindingRepository findingRepository) {
        this.findingRepository = findingRepository;
    }

    public String enrich(FindingDraft draft) {
        JsonNode pb = match(draft);
        if (pb == null) return draft.getRemediation();
        draft.setPlaybookId(pb.path("id").asText(null));
        StringBuilder sb = new StringBuilder();
        if (draft.getRemediation() != null && !draft.getRemediation().isBlank()) {
            sb.append(draft.getRemediation()).append("\n\n");
        }
        sb.append("Playbook: ").append(pb.path("title").asText(pb.path("id").asText(""))).append('\n');
        int i = 1;
        for (JsonNode step : pb.path("steps")) {
            sb.append(i++).append(". ").append(step.asText()).append('\n');
        }
        String text = sb.toString().trim();
        draft.setRemediation(text);
        return text;
    }

    public List<Map<String, Object>> list() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (JsonNode pb : playbooks()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", pb.path("id").asText());
            m.put("title", pb.path("title").asText());
            List<String> steps = new ArrayList<>();
            pb.path("steps").forEach(s -> steps.add(s.asText()));
            m.put("steps", steps);
            out.add(m);
        }
        return out;
    }

    public JsonNode match(FindingDraft draft) {
        for (JsonNode pb : playbooks()) {
            if (matches(pb.path("matchAny"), draft)) return pb;
        }
        return null;
    }

    /** Match playbook for a persisted finding or free-form category/subCategory cues. */
    public Map<String, Object> matchQuery(UUID findingId, String category, String subCategory) {
        FindingDraft draft = new FindingDraft();
        if (findingId != null) {
            FindingEntity f = findingRepository.findById(findingId)
                    .orElseThrow(() -> new IllegalArgumentException("Finding not found"));
            draft.setCategory(f.getCategory());
            draft.setSubCategory(f.getSubCategory());
            draft.setExposure(f.getExposure());
            draft.setKev(f.isKev());
        } else {
            if (category != null && !category.isBlank()) {
                try {
                    draft.setCategory(FindingCategory.valueOf(category.trim().toUpperCase(Locale.ROOT)));
                } catch (IllegalArgumentException ignored) {
                }
            }
            draft.setSubCategory(subCategory);
        }
        JsonNode pb = match(draft);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("findingId", findingId == null ? null : findingId.toString());
        out.put("matched", pb != null);
        if (pb == null) {
            out.put("message", "No playbook matched");
            return out;
        }
        out.put("playbookId", pb.path("id").asText());
        out.put("title", pb.path("title").asText());
        List<String> steps = new ArrayList<>();
        pb.path("steps").forEach(s -> steps.add(s.asText()));
        out.put("steps", steps);
        return out;
    }

    private boolean matches(JsonNode matchAny, FindingDraft d) {
        if (!matchAny.isArray()) return false;
        for (JsonNode rule : matchAny) {
            if (rule.has("category") && d.getCategory() != null
                    && rule.path("category").asText().equalsIgnoreCase(d.getCategory().name())) {
                return true;
            }
            if (rule.has("subCategoryContains")) {
                String needle = rule.path("subCategoryContains").asText("").toUpperCase(Locale.ROOT);
                String sub = d.getSubCategory() == null ? "" : d.getSubCategory().toUpperCase(Locale.ROOT);
                if (!needle.isBlank() && sub.contains(needle)) return true;
            }
            if (rule.has("exposure") && d.getExposure() == Exposure.PUBLIC
                    && "PUBLIC".equalsIgnoreCase(rule.path("exposure").asText())) {
                return true;
            }
            if (rule.path("kev").asBoolean(false) && d.isKev()) return true;
        }
        return false;
    }

    private List<JsonNode> playbooks() {
        if (cached != null) return cached;
        synchronized (this) {
            if (cached != null) return cached;
            List<JsonNode> out = new ArrayList<>();
            try {
                Resource[] resources = new PathMatchingResourcePatternResolver()
                        .getResources("classpath:playbooks/*.yaml");
                for (Resource r : resources) {
                    try (InputStream in = r.getInputStream()) {
                        out.add(yaml.readTree(in));
                    }
                }
            } catch (Exception ignored) {
            }
            cached = List.copyOf(out);
            return cached;
        }
    }
}
