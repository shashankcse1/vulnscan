package com.vulnscan.engine.ownership;

import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RepositoryEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.RepositoryRepository;
import com.vulnscan.core.spi.FindingDraft;
import org.springframework.stereotype.Service;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Phase 8 ownership: CODEOWNERS hints + repository/application owners → finding assignee.
 */
@Service
public class OwnershipService {

    private final RepositoryRepository repositoryRepository;
    private final ApplicationRepository applicationRepository;

    public OwnershipService(RepositoryRepository repositoryRepository,
                            ApplicationRepository applicationRepository) {
        this.repositoryRepository = repositoryRepository;
        this.applicationRepository = applicationRepository;
    }

    public void applyHints(FindingDraft draft, FindingEntity entity, String scanTarget, java.util.UUID repositoryId) {
        String pathHint = draft.getLocation() == null ? "" : draft.getLocation();
        String owner = null;
        String source = null;

        // 1) CODEOWNERS from filesystem target
        Optional<String> fromCodeowners = resolveFromCodeowners(scanTarget, pathHint);
        if (fromCodeowners.isPresent()) {
            owner = fromCodeowners.get();
            source = "CODEOWNERS";
        }

        // 2) Repository owners
        if (owner == null && repositoryId != null) {
            RepositoryEntity repo = repositoryRepository.findById(repositoryId).orElse(null);
            if (repo != null && repo.getOwners() != null && !repo.getOwners().isBlank()) {
                owner = firstToken(repo.getOwners());
                source = "repository";
            }
        }

        // 3) Match application by repo id
        if (owner == null && repositoryId != null) {
            for (ApplicationEntity app : applicationRepository.findAll()) {
                String ids = app.getRepositoryIds() == null ? "" : app.getRepositoryIds();
                if (ids.contains(repositoryId.toString()) && app.getOwners() != null && !app.getOwners().isBlank()) {
                    owner = firstToken(app.getOwners());
                    source = "application:" + app.getName();
                    break;
                }
            }
        }

        if (owner != null) {
            entity.setAssignee(owner);
            entity.setOwnerHint(source == null ? owner : source + " → " + owner);
        }
    }

    public Map<String, Object> unassignedSummary(List<FindingEntity> findings) {
        long unassigned = findings.stream()
                .filter(f -> f.getAssignee() == null || f.getAssignee().isBlank())
                .count();
        Map<String, Long> byOwner = new LinkedHashMap<>();
        for (FindingEntity f : findings) {
            String a = f.getAssignee() == null || f.getAssignee().isBlank() ? "(unassigned)" : f.getAssignee();
            byOwner.merge(a, 1L, Long::sum);
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("unassigned", unassigned);
        m.put("byAssignee", byOwner);
        return m;
    }

    Optional<String> resolveFromCodeowners(String scanTarget, String location) {
        if (scanTarget == null || scanTarget.isBlank()) return Optional.empty();
        Path root = Path.of(scanTarget);
        if (!Files.isDirectory(root)) {
            root = root.getParent();
        }
        if (root == null || !Files.isDirectory(root)) return Optional.empty();
        Path co = firstExisting(root.resolve("CODEOWNERS"),
                root.resolve(".github/CODEOWNERS"),
                root.resolve("docs/CODEOWNERS"));
        if (co == null) return Optional.empty();
        try {
            List<String> lines = Files.readAllLines(co);
            String rel = normalizeLocation(location, root);
            String bestOwners = null;
            int bestLen = -1;
            for (String line : lines) {
                String t = line.trim();
                if (t.isEmpty() || t.startsWith("#")) continue;
                String[] parts = t.split("\\s+");
                if (parts.length < 2) continue;
                String pattern = parts[0];
                if (patternMatches(pattern, rel) && pattern.length() >= bestLen) {
                    bestLen = pattern.length();
                    bestOwners = parts[1].replace("@", "");
                }
            }
            return Optional.ofNullable(bestOwners);
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    private static Path firstExisting(Path... paths) {
        for (Path p : paths) {
            if (Files.isRegularFile(p)) return p;
        }
        return null;
    }

    private static String normalizeLocation(String location, Path root) {
        if (location == null) return "";
        String loc = location.replace('\\', '/');
        String rootStr = root.toAbsolutePath().toString().replace('\\', '/');
        if (loc.startsWith(rootStr)) {
            loc = loc.substring(rootStr.length());
        }
        while (loc.startsWith("/")) loc = loc.substring(1);
        // strip line numbers :123
        int colon = loc.lastIndexOf(':');
        if (colon > 0 && loc.substring(colon + 1).chars().allMatch(Character::isDigit)) {
            loc = loc.substring(0, colon);
        }
        return loc.toLowerCase(Locale.ROOT);
    }

    private static boolean patternMatches(String pattern, String path) {
        String p = pattern.replace('\\', '/').toLowerCase(Locale.ROOT);
        if (p.startsWith("/")) p = p.substring(1);
        if (p.endsWith("/")) {
            return path.startsWith(p) || path.contains("/" + p);
        }
        if (p.contains("*")) {
            String regex = p.replace(".", "\\.").replace("**", ".*").replace("*", "[^/]*");
            return path.matches(regex) || path.endsWith(p.replace("*", ""));
        }
        return path.equals(p) || path.endsWith("/" + p) || path.startsWith(p + "/") || path.contains("/" + p);
    }

    private static String firstToken(String owners) {
        for (String part : owners.split("[,;\\s]+")) {
            if (!part.isBlank()) return part.replace("@", "").trim();
        }
        return owners.trim();
    }

    /** Parse CODEOWNERS file content (test helper). */
    public List<String> parseOwnersForPath(String codeownersContent, String relativePath) {
        List<String> out = new ArrayList<>();
        String rel = relativePath == null ? "" : relativePath.toLowerCase(Locale.ROOT);
        String best = null;
        int bestLen = -1;
        for (String line : codeownersContent.split("\n")) {
            String t = line.trim();
            if (t.isEmpty() || t.startsWith("#")) continue;
            String[] parts = t.split("\\s+");
            if (parts.length < 2) continue;
            if (patternMatches(parts[0], rel) && parts[0].length() >= bestLen) {
                bestLen = parts[0].length();
                best = parts[1].replace("@", "");
            }
        }
        if (best != null) out.add(best);
        return out;
    }
}
