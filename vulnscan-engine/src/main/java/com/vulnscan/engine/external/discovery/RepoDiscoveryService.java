package com.vulnscan.engine.discovery;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.RepoProvider;
import com.vulnscan.core.entity.RepositoryEntity;
import com.vulnscan.core.repository.RepositoryRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

@Service
public class RepoDiscoveryService {

    private final RepositoryRepository repositoryRepository;
    private final LanguageDetector languageDetector;
    private final ObjectMapper objectMapper;

    public RepoDiscoveryService(RepositoryRepository repositoryRepository,
                                LanguageDetector languageDetector) {
        this.repositoryRepository = repositoryRepository;
        this.languageDetector = languageDetector;
        this.objectMapper = new ObjectMapper();
    }

    @Transactional
    public DiscoveryReport discoverFilesystem(Path root) {
        List<RepositoryEntity> found = new ArrayList<>();
        Map<String, Integer> byLanguage = new HashMap<>();
        Map<String, Integer> byEcosystem = new HashMap<>();
        int monorepos = 0;

        List<Path> roots = new ArrayList<>();
        if (Files.exists(root.resolve(".git")) || hasManifest(root)) {
            roots.add(root);
        }
        try (Stream<Path> walk = Files.walk(root, 3)) {
            walk.filter(Files::isDirectory)
                    .filter(p -> Files.exists(p.resolve(".git")) || hasManifest(p))
                    .filter(p -> !p.equals(root))
                    .forEach(roots::add);
        } catch (Exception ignored) {
        }

        for (Path repoPath : roots.stream().distinct().toList()) {
            LanguageDetector.Fingerprint fp = languageDetector.detect(repoPath);
            RepositoryEntity entity = repositoryRepository.findByLocalPath(repoPath.toAbsolutePath().toString())
                    .orElseGet(RepositoryEntity::new);
            if (entity.getId() == null) {
                entity.setId(UUID.randomUUID());
            }
            entity.setName(repoPath.getFileName().toString());
            entity.setProvider(RepoProvider.LOCAL);
            entity.setLocalPath(repoPath.toAbsolutePath().toString());
            entity.setLanguages(String.join(",", fp.languages()));
            entity.setEcosystems(String.join(",", fp.ecosystems()));
            entity.setMonorepo(fp.monorepo());
            entity.setLastDiscoveredAt(Instant.now());
            try {
                entity.setManifestsJson(objectMapper.writeValueAsString(fp.manifests()));
            } catch (Exception e) {
                entity.setManifestsJson("[]");
            }
            repositoryRepository.save(entity);
            found.add(entity);
            fp.languages().forEach(l -> byLanguage.merge(l, 1, Integer::sum));
            fp.ecosystems().forEach(e -> byEcosystem.merge(e, 1, Integer::sum));
            if (fp.monorepo()) {
                monorepos++;
            }
        }

        return new DiscoveryReport(found.size(), byLanguage, byEcosystem, monorepos, found);
    }

    private boolean hasManifest(Path path) {
        return Files.exists(path.resolve("pom.xml"))
                || Files.exists(path.resolve("package.json"))
                || Files.exists(path.resolve("go.mod"))
                || Files.exists(path.resolve("requirements.txt"))
                || Files.exists(path.resolve("Cargo.toml"));
    }

    public record DiscoveryReport(
            int repositoriesFound,
            Map<String, Integer> byLanguage,
            Map<String, Integer> byEcosystem,
            int monorepos,
            List<RepositoryEntity> repositories
    ) {
    }
}
