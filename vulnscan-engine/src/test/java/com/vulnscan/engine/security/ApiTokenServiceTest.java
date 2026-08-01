package com.vulnscan.engine.security;

import com.vulnscan.core.domain.Role;
import com.vulnscan.core.entity.ApiTokenEntity;
import com.vulnscan.core.repository.ApiTokenRepository;
import com.vulnscan.engine.audit.AuditService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ApiTokenServiceTest {

    @Mock ApiTokenRepository repository;
    @Mock AuditService auditService;
    @InjectMocks ApiTokenService service;

    @Test
    void createHashesSecretAndAuthenticates() {
        when(repository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        Map<String, Object> created = service.create("bot", "VIEWER", null, null, "admin");
        String token = (String) created.get("token");
        assertTrue(token.startsWith("vs_"));

        ArgumentCaptor<ApiTokenEntity> cap = ArgumentCaptor.forClass(ApiTokenEntity.class);
        verify(repository).save(cap.capture());
        ApiTokenEntity stored = cap.getValue();
        assertEquals(ApiTokenService.sha256(token), stored.getTokenHash());
        assertFalse(stored.getTokenHash().contains(token));

        when(repository.findByTokenHashAndRevokedAtIsNull(stored.getTokenHash()))
                .thenReturn(Optional.of(stored));
        Optional<ApiTokenService.ResolvedToken> resolved = service.authenticate(token);
        assertTrue(resolved.isPresent());
        assertEquals(Role.VIEWER, resolved.get().role());
    }
}
