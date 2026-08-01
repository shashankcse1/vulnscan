package com.vulnscan.engine.supplychain;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Wave 57 — SLSA provenance verifier lite (policy evaluate + DSSE/subject/builder checks).
 * Not a full Sigstore/SLSA reference verifier.
 */
@Service
public class SlsaVerifierService {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final FindingRepository findingRepository;
    private final SupplyChainAttestService attestService;

    public SlsaVerifierService(FindingRepository findingRepository,
                               SupplyChainAttestService attestService) {
        this.findingRepository = findingRepository;
        this.attestService = attestService;
    }

    public Map<String, Object> policy() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("trustedBuilders", trustedBuilders());
        out.put("requireSubjectDigest", requireSubjectDigest());
        out.put("requireSlsaPredicate", requireSlsaPredicate());
        out.put("minLevelCue", minLevelCue());
        out.put("supportedPredicates", List.of(
                "https://slsa.dev/provenance/v1",
                "https://slsa.dev/provenance/v0.2",
                "https://in-toto.io/Statement/v0.1"
        ));
        out.put("env", Map.of(
                "VULNSCAN_SLSA_TRUSTED_BUILDERS", System.getenv().getOrDefault("VULNSCAN_SLSA_TRUSTED_BUILDERS", ""),
                "VULNSCAN_SLSA_REQUIRE_SUBJECT_DIGEST", System.getenv().getOrDefault("VULNSCAN_SLSA_REQUIRE_SUBJECT_DIGEST", ""),
                "VULNSCAN_SLSA_REQUIRE_PREDICATE", System.getenv().getOrDefault("VULNSCAN_SLSA_REQUIRE_PREDICATE", ""),
                "VULNSCAN_SLSA_MIN_LEVEL", System.getenv().getOrDefault("VULNSCAN_SLSA_MIN_LEVEL", "")
        ));
        out.put("cue", "SLSA verifier lite policy — env overrides; not full SLSA reference impl");
        return out;
    }

    public Map<String, Object> verify(Map<String, Object> body) {
        String image = str(body, "image");
        String digest = firstNonBlank(str(body, "digest"),
                AttestationCueParser.extractDigestFromImage(image),
                AttestationCueParser.normalizeDigest(str(body, "sha256")));
        String attestationJson = extractAttestationJson(body);

        Map<String, Object> policy = mergePolicy(body);
        Map<String, Object> parsed = AttestationCueParser.parse(attestationJson);
        List<String> violations = new ArrayList<>();
        List<Map<String, Object>> checks = new ArrayList<>();

        boolean present = Boolean.TRUE.equals(parsed.get("present"));
        boolean slsa = Boolean.TRUE.equals(parsed.get("slsa"));
        checks.add(check("attestationPresent", present, present ? "Attestation document parsed" : "No attestation"));
        if (!present) violations.add("Attestation missing or unparseable");

        boolean requireSlsa = Boolean.TRUE.equals(policy.get("requireSlsaPredicate"));
        checks.add(check("slsaPredicate", !requireSlsa || slsa,
                slsa ? "SLSA predicateType detected" : "SLSA predicate not detected"));
        if (requireSlsa && !slsa) violations.add("SLSA predicateType required");

        String builderId = parsed.get("builderId") == null ? null : String.valueOf(parsed.get("builderId"));
        @SuppressWarnings("unchecked")
        List<String> trusted = (List<String>) policy.get("trustedBuilders");
        boolean builderOk = trusted == null || trusted.isEmpty()
                || (builderId != null && trusted.stream().anyMatch(t -> builderMatches(builderId, t)));
        checks.add(check("trustedBuilder", builderOk,
                builderId == null ? "No builderId in attestation"
                        : (builderOk ? "Builder trusted: " + builderId : "Builder not trusted: " + builderId)));
        if (trusted != null && !trusted.isEmpty() && !builderOk) {
            violations.add("Builder not in trusted list: " + builderId);
        }

        boolean requireDigest = Boolean.TRUE.equals(policy.get("requireSubjectDigest"));
        @SuppressWarnings("unchecked")
        List<String> subjectDigests = (List<String>) parsed.getOrDefault("subjectDigests", List.of());
        boolean subjectBound = true;
        if (requireDigest) {
            if (digest == null || digest.isBlank()) {
                subjectBound = false;
                violations.add("Expected subject digest required but not provided (image@sha256 or digest)");
            } else if (subjectDigests == null || subjectDigests.isEmpty()) {
                subjectBound = false;
                violations.add("Attestation has no subject digests to bind");
            } else {
                String want = AttestationCueParser.normalizeDigest(digest);
                subjectBound = subjectDigests.stream().anyMatch(d -> want.equals(AttestationCueParser.normalizeDigest(d)));
                if (!subjectBound) violations.add("Subject digest mismatch; expected " + want);
            }
        } else if (digest != null && subjectDigests != null && !subjectDigests.isEmpty()) {
            String want = AttestationCueParser.normalizeDigest(digest);
            subjectBound = subjectDigests.stream().anyMatch(d -> want.equals(AttestationCueParser.normalizeDigest(d)));
        }
        checks.add(check("subjectBinding", !requireDigest || subjectBound,
                subjectBound ? "Subject digest binding OK" : "Subject digest binding failed"));

        int level = parsed.get("slsaLevelCue") instanceof Number n ? n.intValue() : 0;
        int minLevel = ((Number) policy.getOrDefault("minLevelCue", 1)).intValue();
        boolean levelOk = level >= minLevel;
        checks.add(check("minLevelCue", levelOk, "slsaLevelCue=" + level + " min=" + minLevel));
        if (!levelOk) violations.add("SLSA level cue " + level + " < min " + minLevel);

        boolean passed = violations.isEmpty();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("passed", passed);
        out.put("image", image);
        out.put("digest", digest);
        out.put("parsed", parsed);
        out.put("policy", policy);
        out.put("checks", checks);
        out.put("violations", violations);
        out.put("cue", passed
                ? "SLSA verify lite passed (structural/policy — not full Sigstore)"
                : "SLSA verify lite failed — see violations");
        return out;
    }

    public Map<String, Object> verifyBatch(Map<String, Object> body) {
        List<Map<String, Object>> results = new ArrayList<>();
        int passed = 0;
        int failed = 0;
        Object raw = body == null ? null : body.get("items");
        if (raw instanceof List<?> list) {
            for (Object o : list) {
                if (!(o instanceof Map<?, ?>)) continue;
                @SuppressWarnings("unchecked")
                Map<String, Object> item = (Map<String, Object>) o;
                Map<String, Object> req = new LinkedHashMap<>(item);
                if (body != null) {
                    if (body.get("trustedBuilders") != null) req.putIfAbsent("trustedBuilders", body.get("trustedBuilders"));
                    if (body.get("requireSubjectDigest") != null) req.putIfAbsent("requireSubjectDigest", body.get("requireSubjectDigest"));
                    if (body.get("requireSlsaPredicate") != null) req.putIfAbsent("requireSlsaPredicate", body.get("requireSlsaPredicate"));
                    if (body.get("minLevelCue") != null) req.putIfAbsent("minLevelCue", body.get("minLevelCue"));
                }
                Map<String, Object> one = verify(req);
                results.add(one);
                if (Boolean.TRUE.equals(one.get("passed"))) passed++;
                else failed++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", results.size());
        out.put("passedCount", passed);
        out.put("failedCount", failed);
        out.put("passed", failed == 0 && !results.isEmpty());
        out.put("results", results);
        out.put("cue", "Batch SLSA verify lite");
        return out;
    }

    public Map<String, Object> evaluatePolicy(Map<String, Object> body) {
        Map<String, Object> result = verify(body == null ? Map.of() : body);
        result.put("cue", "SLSA policy evaluate — same engine as /attestations/verify");
        return result;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(int limit) {
        Map<String, Object> base = attestService.attestationsSummary(limit);
        Map<String, Object> builders = builders();
        base.put("builders", builders.get("builders"));
        base.put("trustedBuilderHits", builders.get("trustedHits"));
        base.put("untrustedBuilderHits", builders.get("untrustedHits"));
        base.put("verifierPolicy", policy());
        base.put("cue", "Supply-chain attestation summary + SLSA verifier lite cues");
        return base;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> subject(String digest) {
        String want = AttestationCueParser.normalizeDigest(digest);
        if (want == null || want.isBlank()) {
            throw new IllegalArgumentException("digest required");
        }
        List<Map<String, Object>> findings = new ArrayList<>();
        for (FindingEntity f : findingRepository.findAll()) {
            if (f.getCategory() != FindingCategory.PROVENANCE) continue;
            String loc = f.getLocation() == null ? "" : f.getLocation();
            String blob = (loc + "|" + (f.getDescription() == null ? "" : f.getDescription())
                    + "|" + (f.getTitle() == null ? "" : f.getTitle())).toLowerCase(Locale.ROOT);
            String locDigest = AttestationCueParser.extractDigestFromImage(loc);
            boolean hit = want.equals(locDigest) || blob.contains(want);
            if (!hit) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", f.getId().toString());
            row.put("title", f.getTitle());
            row.put("subCategory", f.getSubCategory());
            row.put("status", f.getStatus() == null ? null : f.getStatus().name());
            row.put("location", f.getLocation());
            row.put("severity", f.getSeverity() == null ? null : f.getSeverity().name());
            findings.add(row);
            if (findings.size() >= 50) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("digest", want);
        out.put("count", findings.size());
        out.put("findings", findings);
        out.put("cue", "PROVENANCE findings bound to subject digest");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> builders() {
        Map<String, Long> counts = new LinkedHashMap<>();
        Set<String> trusted = new LinkedHashSet<>(trustedBuilders());
        long trustedHits = 0;
        long untrustedHits = 0;
        for (FindingEntity f : findingRepository.findAll()) {
            if (f.getCategory() != FindingCategory.PROVENANCE) continue;
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN
                    && f.getStatus() != FindingStatus.FIXED
                    && f.getStatus() != FindingStatus.ACCEPTED) {
                continue;
            }
            String desc = f.getDescription() == null ? "" : f.getDescription();
            String builder = null;
            int idx = desc.indexOf("builderId=");
            if (idx >= 0) {
                String rest = desc.substring(idx + "builderId=".length()).trim();
                int sp = rest.indexOf(' ');
                builder = sp > 0 ? rest.substring(0, sp) : rest;
                if ("null".equalsIgnoreCase(builder)) builder = null;
            }
            if (builder == null || builder.isBlank()) continue;
            final String builderId = builder;
            counts.merge(builderId, 1L, Long::sum);
            boolean ok = trusted.isEmpty() || trusted.stream().anyMatch(t -> builderMatches(builderId, t));
            if (ok && !trusted.isEmpty()) trustedHits++;
            else if (!trusted.isEmpty()) untrustedHits++;
        }
        List<Map<String, Object>> rows = counts.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .map(e -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("builderId", e.getKey());
                    m.put("count", e.getValue());
                    m.put("trusted", trusted.isEmpty()
                            || trusted.stream().anyMatch(t -> builderMatches(e.getKey(), t)));
                    return m;
                })
                .collect(Collectors.toList());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("builders", rows);
        out.put("count", rows.size());
        out.put("trustedHits", trustedHits);
        out.put("untrustedHits", untrustedHits);
        out.put("trustedBuilders", trusted);
        out.put("cue", "Builder identity rollup from PROVENANCE finding cues");
        return out;
    }

    private Map<String, Object> mergePolicy(Map<String, Object> body) {
        Map<String, Object> p = new LinkedHashMap<>();
        List<String> trusted = trustedBuilders();
        if (body != null && body.get("trustedBuilders") != null) {
            trusted = normalizeList(body.get("trustedBuilders"));
        }
        p.put("trustedBuilders", trusted);
        boolean requireDigest = requireSubjectDigest();
        if (body != null && body.get("requireSubjectDigest") != null) {
            requireDigest = Boolean.parseBoolean(String.valueOf(body.get("requireSubjectDigest")));
        }
        p.put("requireSubjectDigest", requireDigest);
        boolean requireSlsa = requireSlsaPredicate();
        if (body != null && body.get("requireSlsaPredicate") != null) {
            requireSlsa = Boolean.parseBoolean(String.valueOf(body.get("requireSlsaPredicate")));
        }
        p.put("requireSlsaPredicate", requireSlsa);
        int min = minLevelCue();
        if (body != null && body.get("minLevelCue") != null) {
            try {
                min = Integer.parseInt(String.valueOf(body.get("minLevelCue")));
            } catch (Exception ignored) {
            }
        }
        p.put("minLevelCue", Math.max(0, Math.min(min, 3)));
        return p;
    }

    private static List<String> trustedBuilders() {
        String env = System.getenv("VULNSCAN_SLSA_TRUSTED_BUILDERS");
        if (env == null || env.isBlank()) return List.of();
        return Arrays.stream(env.split("[,\\s]+"))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();
    }

    private static boolean requireSubjectDigest() {
        String v = System.getenv("VULNSCAN_SLSA_REQUIRE_SUBJECT_DIGEST");
        return v != null && !v.isBlank() && !"false".equalsIgnoreCase(v) && !"0".equals(v);
    }

    private static boolean requireSlsaPredicate() {
        String v = System.getenv("VULNSCAN_SLSA_REQUIRE_PREDICATE");
        if (v == null || v.isBlank()) return true; // default on for verifier
        return !"false".equalsIgnoreCase(v) && !"0".equals(v);
    }

    private static int minLevelCue() {
        String v = System.getenv("VULNSCAN_SLSA_MIN_LEVEL");
        if (v == null || v.isBlank()) return 1;
        try {
            return Math.max(0, Math.min(Integer.parseInt(v.trim()), 3));
        } catch (Exception e) {
            return 1;
        }
    }

    private static boolean builderMatches(String builderId, String trusted) {
        if (builderId == null || trusted == null) return false;
        String b = builderId.toLowerCase(Locale.ROOT);
        String t = trusted.toLowerCase(Locale.ROOT);
        return b.equals(t) || b.startsWith(t) || b.contains(t);
    }

    private static Map<String, Object> check(String name, boolean ok, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("name", name);
        m.put("ok", ok);
        m.put("detail", detail);
        return m;
    }

    private static List<String> normalizeList(Object raw) {
        if (raw instanceof List<?> list) {
            List<String> out = new ArrayList<>();
            for (Object o : list) {
                if (o != null && !String.valueOf(o).isBlank()) out.add(String.valueOf(o).trim());
            }
            return out;
        }
        if (raw == null) return List.of();
        return Arrays.stream(String.valueOf(raw).split("[,\\s]+"))
                .map(String::trim).filter(s -> !s.isEmpty()).toList();
    }

    private static String extractAttestationJson(Map<String, Object> body) {
        if (body == null) return null;
        Object raw = body.get("attestationJson");
        if (raw == null) raw = body.get("attestation");
        if (raw == null) return null;
        if (raw instanceof String s) {
            String t = s.trim();
            return t.isBlank() || "null".equalsIgnoreCase(t) ? null : t;
        }
        try {
            return MAPPER.writeValueAsString(raw);
        } catch (Exception e) {
            return String.valueOf(raw);
        }
    }

    private static String str(Map<String, Object> body, String key) {
        if (body == null || body.get(key) == null) return null;
        String s = String.valueOf(body.get(key)).trim();
        return s.isBlank() || "null".equalsIgnoreCase(s) ? null : s;
    }

    private static String firstNonBlank(String... vals) {
        if (vals == null) return null;
        for (String v : vals) {
            if (v != null && !v.isBlank()) return v;
        }
        return null;
    }
}
