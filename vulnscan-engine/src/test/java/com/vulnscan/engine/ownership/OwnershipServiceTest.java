package com.vulnscan.engine.ownership;

import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RepositoryEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.RepositoryRepository;
import com.vulnscan.core.spi.FindingDraft;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class OwnershipServiceTest {

    @Mock
    RepositoryRepository repositoryRepository;
    @Mock
    ApplicationRepository applicationRepository;

    @InjectMocks
    OwnershipService service;

    @TempDir
    Path temp;

    @Test
    void parseOwnersForPathPicksLongestMatch() {
        String co = """
                # comment
                * @default-owner
                /src/ @src-team
                /src/security/ @sec-team
                """;
        List<String> owners = service.parseOwnersForPath(co, "src/security/Auth.java");
        assertEquals(List.of("sec-team"), owners);
    }

    @Test
    void applyHintsFromCodeownersFile() throws Exception {
        Files.writeString(temp.resolve("CODEOWNERS"), "* @platform\nsrc/ @backend\n");
        FindingDraft draft = new FindingDraft().setLocation(temp.resolve("src/App.java").toString());
        FindingEntity entity = new FindingEntity();
        service.applyHints(draft, entity, temp.toString(), null);
        assertEquals("backend", entity.getAssignee());
        assertTrue(entity.getOwnerHint().contains("CODEOWNERS"));
    }

    @Test
    void applyHintsFromRepositoryOwners() {
        UUID repoId = UUID.randomUUID();
        RepositoryEntity repo = new RepositoryEntity();
        repo.setId(repoId);
        repo.setOwners("alice, bob");
        when(repositoryRepository.findById(repoId)).thenReturn(Optional.of(repo));
        FindingDraft draft = new FindingDraft().setLocation("foo.java");
        FindingEntity entity = new FindingEntity();
        service.applyHints(draft, entity, "/nonexistent", repoId);
        assertEquals("alice", entity.getAssignee());
        assertTrue(entity.getOwnerHint().contains("repository"));
    }
}
